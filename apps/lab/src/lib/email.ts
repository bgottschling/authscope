// The email lab, part one: sign-in codes and magic links, sent over SMTP to
// the lab's mail catcher and read in the run's inbox. Attacks: guessing an
// emailed code, a mail scanner that opens every link, and a link sent to
// someone else (login CSRF).
//
// Both flows work on the run's password accounts: every account has an
// address, <name>@<run tag>.inbox.test.

import { randomInt } from "node:crypto";
import * as email from "@authscope/engine/email";
import { formatChance } from "@authscope/engine/otp";
import { formatLongDuration } from "@authscope/engine/password";
import type { Actor } from "@/shared/events";
import { config } from "./config";
import { emit } from "./events";
import { addressOf, inboxDomain, newestMatching, sendMail, usernameFrom } from "./mail";
import { FlowError } from "./passkey";
import { ensureDirectory } from "./password";
import { mac } from "./secretbox";
import { describeSession } from "./session";
import {
  accountKey,
  activeEmailCode,
  emailToken,
  emailTokensSince,
  passwordAccount,
  randomId,
  recordCodeAttempt,
  saveEmailToken,
  spendEmailToken,
  cancelEmailTokens,
  type EmailToken,
  type PasswordAccount,
  type Session,
} from "./store";
import { markFailed, recordSignIn, step } from "./telemetry";

const CODE_MINUTES = email.EMAIL_CODE_LIMITS.codeMinutes;
const LINK_MINUTES = 15;
/** How fast the simulated attacker guesses emailed codes. */
const GUESSES_PER_SECOND = 200;

type StartSession = (s: Omit<Session, "idHash" | "createdAt" | "expiresAt">) => Promise<Session>;

const masked = (token: string) => `${token.slice(0, 6)}…${token.slice(-4)}`;
const codeHash = (runId: string, username: string, code: string) => mac(`${accountKey(runId, username)}/code/${code}`);

// ---------- Shared: who it's for, and sending ----------

/**
 * Finds the account an address belongs to. Unknown addresses get the same
 * answer as real ones unless the server is leaky; then they get a 404.
 * Returns undefined when there's nothing to send.
 */
export async function recipient(runId: string, who: unknown, flow: string, leaky: boolean): Promise<{ account: PasswordAccount; to: string } | undefined> {
  const username = usernameFrom(runId, who);
  if (!username || !/^[A-Za-z0-9._-]{1,32}$/.test(username)) {
    throw new FlowError(400, `Use a username, or an address in this run's inbox (name@${inboxDomain(runId)}).`);
  }
  const account = await passwordAccount(runId, username);
  if (account) return { account, to: addressOf(runId, account.username) };
  if (leaky) {
    emit({ runId, from: "app", to: "browser", kind: "response", label: "404: no account with that email", status: "fail", checks: [email.checkUniformAnswer(true, flow)] });
    throw new FlowError(404, "No account with that email.");
  }
  emit({
    runId,
    from: "app",
    to: "browser",
    kind: "response",
    label: "202: if an account exists, an email is on its way",
    status: "pass",
    checks: [email.checkUniformAnswer(false, flow)],
    payload: { sent: "nothing: there's no such account, and the answer doesn't say so" },
  });
  return undefined;
}

/**
 * Sends the message and draws the SMTP conversation. In "now" mode the reply
 * waits for the mail server, as a leaky server does; otherwise the email goes
 * out after the answer, so timing says nothing about the account.
 */
export async function deliver(runId: string, m: { to: string; subject: string; text: string; what: string }, now: boolean): Promise<void> {
  const send = async () => {
    try {
      const sent = await sendMail(m);
      emit({
        runId,
        from: "app",
        to: "mail",
        kind: "request",
        label: `SMTP: ${m.what} to ${m.to}`,
        status: "pass",
        payload: { transcript: sent.transcript, took: `${sent.ms.toFixed(0)} ms`, subject: m.subject, deliveredTo: "the lab's mail catcher, which delivers nothing further" },
      });
    } catch (e) {
      emit({ runId, from: "app", to: "mail", kind: "request", label: `SMTP failed: ${(e as Error).message}`, status: "fail" });
      if (now) throw new FlowError(502, `The mail server didn't take the message: ${(e as Error).message}`);
    }
  };
  if (now) await send();
  else void send();
}

// ---------- Sign-in codes ----------

export interface CodeSettings {
  leaky: boolean;
  /** 5 wrong tries per code, 5 codes an hour per account. */
  limited: boolean;
}

export function sendSignInCode(runId: string, who: unknown, s: CodeSettings, opts: { from?: Actor; now?: boolean } = {}) {
  return step("email.code.send", { "authscope.run": runId }, async () => {
    emit({ runId, from: opts.from ?? "browser", to: "app", kind: opts.from === "attacker" ? "attack" : "request", label: "POST /api/email/code", payload: { email: String(who ?? "") } });
    const r = await recipient(runId, who, "Sending a code", s.leaky);
    if (!r) return { sent: true };

    if (s.limited && (await emailTokensSince(runId, r.account.username, "code", Date.now() - 3600_000)) >= email.EMAIL_CODE_LIMITS.codesPerHour) {
      emit({ runId, from: "app", to: opts.from ?? "browser", kind: "response", label: "429: too many codes for this account this hour", status: "warn", checks: [email.checkEmailCodeLimits(true, GUESSES_PER_SECOND)] });
      throw new FlowError(429, "Too many codes for this account this hour. Try again later.", { "Retry-After": "3600" });
    }

    // The token and the email. A leaky server does this before answering; a
    // careful one answers first, so a real account answers as fast as a made-up one.
    const work = async () => {
      const code = String(randomInt(0, 1_000_000)).padStart(6, "0");
      const tokenHash = codeHash(runId, r.account.username, code);
      await saveEmailToken({
        tokenHash,
        runId,
        username: r.account.username,
        purpose: "code",
        oneClick: false,
        singleUse: true,
        maxAttempts: s.limited ? email.EMAIL_CODE_LIMITS.triesPerCode : undefined,
        signOutAll: true,
        expiresAt: Date.now() + CODE_MINUTES * 60_000,
      });
      emit({
        runId,
        from: "app",
        to: "database",
        kind: "request",
        label: "INSERT INTO email_tokens (a sign-in code)",
        status: "pass",
        payload: {
          stored: tokenHash,
          why: "HMAC-SHA256 under a key outside the database: six digits are only a million values, so a plain hash would give the code away",
          expires: `${CODE_MINUTES} minutes`,
          wrongTries: s.limited ? `${email.EMAIL_CODE_LIMITS.triesPerCode}, then the code is spent` : "unlimited",
        },
      });
      await deliver(
        runId,
        {
          to: r.to,
          subject: "Your AuthScope lab sign-in code",
          text: `Your sign-in code is ${code}\n\nIt works once, for ${CODE_MINUTES} minutes. If you didn't ask for it, someone typed your address; you can ignore this email.\n\n(The lab sent this to its own mail catcher. Nothing left the machine.)`,
          what: "the sign-in code",
        },
        true,
      );
    };
    if (s.leaky || opts.now) await work();
    else void work().catch((e) => console.error(JSON.stringify({ level: "error", msg: "email failed", error: (e as Error).message })));
    emit({
      runId,
      from: "app",
      to: opts.from ?? "browser",
      kind: "response",
      label: s.leaky ? `200: code sent to ${r.to}` : "202: if an account exists, an email is on its way",
      status: s.leaky ? "warn" : "pass",
      checks: [email.checkUniformAnswer(s.leaky, "Sending a code")],
    });
    return { sent: true, to: s.leaky ? r.to : undefined };
  });
}

type CodeTry = { result: "ok"; account: PasswordAccount } | { result: "wrong"; tries: number; max?: number; spent: boolean } | { result: "none" };

/** One code against the account's waiting code: the same path for a user and the attacker. */
async function tryEmailCode(runId: string, username: string, code: string): Promise<CodeTry> {
  const account = await passwordAccount(runId, username);
  const active = account && (await activeEmailCode(runId, account.username));
  if (!account || !active) return { result: "none" };
  const t = /^\d{6}$/.test(code) ? await emailToken(codeHash(runId, account.username, code)) : undefined;
  if (t && t.purpose === "code" && (await spendEmailToken(t.tokenHash))) {
    await cancelEmailTokens(runId, account.username, "code");
    return { result: "ok", account };
  }
  const tries = await recordCodeAttempt(active.tokenHash);
  return { result: "wrong", tries, max: active.maxAttempts, spent: active.maxAttempts !== undefined && tries >= active.maxAttempts };
}

export function verifySignInCode(runId: string, who: unknown, code: unknown, startSession: StartSession) {
  return step("email.code.verify", { "authscope.run": runId, "authscope.attack": "none" }, async () => {
    const typed = String(code ?? "").replace(/\s/g, "");
    const username = usernameFrom(runId, who);
    emit({ runId, from: "browser", to: "app", kind: "request", label: "POST /api/email/code/verify", payload: { email: String(who ?? ""), code: typed } });
    const t = username ? await tryEmailCode(runId, username, typed) : ({ result: "none" } as const);
    if (t.result === "none") {
      recordSignIn("email", "rejected");
      emit({ runId, from: "app", to: "browser", kind: "response", label: "401: no code waiting for that address", status: "fail" });
      throw new FlowError(401, "No code is waiting for that address: it expired, was used up, or was never sent. Send a new one.");
    }
    if (t.result === "wrong") {
      markFailed("wrong code");
      recordSignIn("email", "rejected");
      emit({
        runId,
        from: "app",
        to: "database",
        kind: "request",
        label: "Compares the code's HMAC with the stored one",
        status: "fail",
        payload: { serverSideOnly: { wrongTries: `${t.tries} of ${t.max ?? "unlimited"}`, then: t.spent ? "this code is spent: a new one must be sent" : undefined } },
      });
      emit({ runId, from: "app", to: "browser", kind: "response", label: "401: wrong code", status: "fail" });
      throw new FlowError(401, t.spent ? "Wrong code. That was the last try for this one: send a new code." : "Wrong code.");
    }
    emit({
      runId,
      from: "app",
      to: "database",
      kind: "request",
      label: "Compares the code's HMAC with the stored one; marks it used",
      status: "pass",
      payload: { proves: "whoever typed it can read this mailbox: the account is only as safe as the email account" },
    });
    const session = await startSession({ method: "email-code", subject: t.account.username, verifiedPerson: false, account: accountKey(runId, t.account.username) });
    recordSignIn("email", "success");
    emit({
      runId,
      from: "app",
      to: "browser",
      kind: "response",
      label: `Signed in as ${t.account.username} with an emailed code (Set-Cookie: session)`,
      status: "pass",
      checks: [{ id: "phishing", label: "Phishing-resistant", status: "info", detail: "no: a fake page can ask for the code and relay it within its 10 minutes" }],
      payload: describeSession(session),
    });
    return { user: t.account.username };
  });
}

/** The attacker knows the address, has the code sent, and guesses it. */
export function guessEmailCode(runId: string, username: unknown, s: CodeSettings) {
  return step("email.attack.guess", { "authscope.run": runId, "authscope.attack": "email-code-guessing" }, async () => {
    if (typeof username !== "string" || !(await passwordAccount(runId, username))) throw new FlowError(404, "No account by that name in this run: create one first.");
    const to = addressOf(runId, username);
    emit({
      runId,
      from: "attacker",
      to: "attacker",
      kind: "attack",
      label: `Knows ${to}; asks for a code and guesses it`,
      status: "warn",
      payload: { odds: "one valid code out of 1,000,000, for 10 minutes", sideEffect: "every code the attacker asks for lands in the victim's inbox" },
    });

    // Real tries first. With limits: until the hourly cap refuses a new code.
    // Without: a dozen guesses at one code, then the simulation.
    let guesses = 0;
    let codes = 0;
    const realLimit = s.limited ? 1000 : 12;
    outer: for (;;) {
      try {
        await sendSignInCode(runId, to, { leaky: false, limited: s.limited }, { from: "attacker", now: true });
        codes++;
      } catch (e) {
        if (e instanceof FlowError && e.status === 429) break;
        throw e;
      }
      for (;;) {
        if (guesses >= realLimit) break outer;
        const guess = String(randomInt(0, 1_000_000)).padStart(6, "0");
        const t = await tryEmailCode(runId, username, guess);
        guesses++;
        if (t.result === "ok") {
          recordSignIn("email", "success", undefined, "email-code-guessing");
          emit({ runId, from: "app", to: "attacker", kind: "response", label: `200: a lucky guess on try ${guesses}`, status: "fail" });
          return { takenOver: true, guesses };
        }
        recordSignIn("email", "failure", undefined, "email-code-guessing");
        if (guesses <= 3) emit({ runId, from: "attacker", to: "app", kind: "attack", label: `Guess ${guesses}: ${guess}`, status: "info" });
        if (t.result !== "wrong" || t.spent) break;
      }
      if (!s.limited) break;
    }

    if (s.limited) {
      const perDay = email.emailGuessesPerDay(true, GUESSES_PER_SECOND);
      emit({
        runId,
        from: "app",
        to: "attacker",
        kind: "response",
        label: `Stopped: ${email.EMAIL_CODE_LIMITS.triesPerCode} tries per code, ${email.EMAIL_CODE_LIMITS.codesPerHour} codes an hour`,
        status: "pass",
        checks: [email.checkEmailCodeLimits(true, GUESSES_PER_SECOND)],
        payload: {
          triedSoFar: `${guesses} guesses over ${codes} codes`,
          aDay: `${perDay} guesses: a ${formatChance(email.emailGuessChance(perDay))} chance`,
          aYear: `a ${formatChance(email.emailGuessChance(perDay * 365))} chance`,
          alsoWorthIt: "an alert when wrong codes pile up, and a notice to the user: someone has their address and is trying",
        },
      });
      return { takenOver: false, guesses, limited: true };
    }

    // No limits: one code's 10 minutes hold 120,000 guesses at this rate, a
    // 12% chance; when it expires, the attacker asks for another.
    const perCode = GUESSES_PER_SECOND * CODE_MINUTES * 60;
    let simCodes = 0;
    let seconds = 0;
    for (;;) {
      simCodes++;
      const position = randomInt(0, 1_000_000);
      if (position < perCode) {
        seconds += position / GUESSES_PER_SECOND;
        break;
      }
      seconds += CODE_MINUTES * 60;
    }
    const total = guesses + (simCodes - 1) * perCode + Math.round((seconds % (CODE_MINUTES * 60)) * GUESSES_PER_SECOND);
    recordSignIn("email", "success", undefined, "email-code-guessing");
    emit({
      runId,
      from: "app",
      to: "attacker",
      kind: "response",
      label: `200: account taken over on code ${simCodes}, ${formatLongDuration(seconds)} in (simulated)`,
      status: "fail",
      checks: [email.checkEmailCodeLimits(false, GUESSES_PER_SECOND)],
      payload: {
        rate: `${GUESSES_PER_SECOND} guesses a second; each code tried in order, without repeats`,
        guesses: total.toLocaleString("en-US"),
        emailsTheVictimGot: simCodes + codes - 1,
        simulation: "After the real tries above, the rest is computed: a code's position among the million values is random, so each code has a 12% chance of falling within its 10 minutes.",
      },
    });
    return { takenOver: true, guesses: total, simulated: true };
  });
}

// ---------- Magic links ----------

export interface LinkSettings {
  leaky: boolean;
  /** The GET itself signs in, instead of showing a page with a button. */
  oneClick: boolean;
  /** Only the browser that asked can use the link. */
  bind: boolean;
}

const linkUrl = (token: string) => `${config.publicUrl}/api/email/link/open?token=${token}`;
export const LINK_PATTERN = /https?:\/\/[^\s]+\/api\/email\/link\/open\?token=([A-Za-z0-9_-]+)/;

/** Sends a sign-in link. Returns the binding nonce for the requesting browser's cookie, when bound. */
export function sendMagicLink(runId: string, who: unknown, s: LinkSettings, opts: { from?: Actor; now?: boolean } = {}) {
  return step("email.link.send", { "authscope.run": runId }, async () => {
    const from = opts.from ?? "browser";
    emit({
      runId,
      from,
      to: "app",
      kind: from === "attacker" ? "attack" : "request",
      label: "POST /api/email/link",
      payload: { email: String(who ?? ""), serverSettings: { opens: s.oneClick ? "signs in on GET" : "a page with a button", binding: s.bind ? "this browser only" : "any browser" } },
    });
    // Every request gets the binding cookie, account or not: a Set-Cookie only
    // for real accounts would say which ones exist.
    const nonce = s.bind ? randomId(16) : undefined;
    const r = await recipient(runId, who, "Sending a link", s.leaky);
    if (!r) return { sent: true, nonce };

    const token = randomId(32);
    const tokenHash = mac(`link/${token}`);
    // Queued after the answer unless the server is leaky, as for codes.
    const work = async () => {
      await saveEmailToken({
        tokenHash,
        runId,
        username: r.account.username,
        purpose: "link",
        browserHash: nonce ? mac(`bind/${nonce}`) : undefined,
        oneClick: s.oneClick,
        singleUse: true,
        signOutAll: true,
        expiresAt: Date.now() + LINK_MINUTES * 60_000,
      });
      emit({
        runId,
        from: "app",
        to: "database",
        kind: "request",
        label: "INSERT INTO email_tokens (a sign-in link)",
        status: "pass",
        checks: [email.checkLinkOnGet(s.oneClick), email.checkLinkBinding(s.bind)],
        payload: {
          stored: tokenHash,
          token: `${masked(token)}: 256 random bits, only its HMAC stored`,
          browserBinding: nonce ? `Set-Cookie: ${config.session.linkCookie} (HttpOnly); its HMAC is stored with the link` : "none",
          expires: `${LINK_MINUTES} minutes, single use`,
        },
      });
      await deliver(
        runId,
        {
          to: r.to,
          subject: "Sign in to AuthScope lab",
          text: `Sign in as ${r.account.username}:\n\n${linkUrl(token)}\n\nThe link works once, for ${LINK_MINUTES} minutes, ${s.bind ? "in the browser where you asked for it" : "in any browser"}. If you didn't ask for it, ignore this email.\n\n(The lab sent this to its own mail catcher. Nothing left the machine.)`,
          what: "a sign-in link",
        },
        true,
      );
    };
    if (s.leaky || opts.now) await work();
    else void work().catch((e) => console.error(JSON.stringify({ level: "error", msg: "email failed", error: (e as Error).message })));
    emit({
      runId,
      from: "app",
      to: from,
      kind: "response",
      label: s.leaky ? `200: link sent to ${r.to}` : "202: if an account exists, an email is on its way",
      status: s.leaky ? "warn" : "pass",
      checks: [email.checkUniformAnswer(s.leaky, "Sending a link")],
    });
    return { sent: true, nonce, to: s.leaky ? r.to : undefined, link: from === "attacker" ? linkUrl(token) : undefined };
  });
}

export type LinkOutcome =
  | { result: "page"; username: string; runId: string }
  | { result: "signed-in"; username: string; runId: string; session?: Session }
  | { result: "refused"; reason: string; runId?: string };

async function findLink(token: unknown): Promise<EmailToken | undefined> {
  if (typeof token !== "string" || !/^[A-Za-z0-9_-]{20,64}$/.test(token)) return undefined;
  const t = await emailToken(mac(`link/${token}`));
  return t?.purpose === "link" ? t : undefined;
}

/** Uses the link: checks the binding, then spends it in one statement, then starts a session. */
async function consume(t: EmailToken, nonce: string | undefined, actor: Actor, startSession?: StartSession): Promise<LinkOutcome> {
  const checks = [email.checkLinkOnGet(t.oneClick), email.checkLinkBinding(!!t.browserHash)];
  if (t.browserHash && (!nonce || mac(`bind/${nonce}`) !== t.browserHash)) {
    emit({
      runId: t.runId,
      from: "app",
      to: actor,
      kind: "response",
      label: "403: this link belongs to another browser",
      status: "pass",
      checks,
      payload: { expected: `the ${config.session.linkCookie} cookie set when the link was requested`, got: nonce ? "a different one" : "no cookie", token: "not spent: it still works in the right browser" },
    });
    return { result: "refused", reason: "This link was requested from another browser. Open it where you asked for it, or ask for a new one here.", runId: t.runId };
  }
  if (!(await spendEmailToken(t.tokenHash))) {
    emit({ runId: t.runId, from: "app", to: actor, kind: "response", label: "410: link already used or expired", status: "fail", checks });
    return { result: "refused", reason: "This link was already used, or it expired. Ask for a new one.", runId: t.runId };
  }
  const session = startSession ? await startSession({ method: "magic-link", subject: t.username, verifiedPerson: false, account: accountKey(t.runId, t.username) }) : undefined;
  recordSignIn("email", "success", undefined, actor === "browser" ? undefined : "link-scanner");
  emit({
    runId: t.runId,
    from: "app",
    to: actor,
    kind: "response",
    label: `Signed in as ${t.username} by magic link${actor === "mail" ? ", in the scanner's session" : " (Set-Cookie: session)"}`,
    status: actor === "browser" ? "pass" : "fail",
    checks,
    payload: session ? describeSession(session) : { session: "created for the scanner, which threw it away; the token is spent" },
  });
  return { result: "signed-in", username: t.username, runId: t.runId, session };
}

/** GET on the emailed link: a page with a button, or (one-click) the sign-in itself. */
export function openLink(token: unknown, nonce: string | undefined, actor: Actor, startSession?: StartSession) {
  return step("email.link.open", { "authscope.attack": actor === "browser" ? "none" : "link-scanner" }, async (): Promise<LinkOutcome> => {
    const t = await findLink(token);
    if (!t) return { result: "refused", reason: "This link isn't valid. Ask for a new one." };
    emit({
      runId: t.runId,
      from: actor,
      to: "app",
      kind: actor === "browser" ? "request" : "attack",
      label: `GET /api/email/link/open?token=${masked(String(token))}${actor === "mail" ? " (a mail scanner)" : ""}`,
      status: actor === "browser" ? undefined : "warn",
      payload: { opens: t.oneClick ? "one-click: this GET signs in" : "a page that asks first" },
    });
    if (t.oneClick) return consume(t, nonce, actor, startSession);
    if (t.usedAt || t.expiresAt < Date.now()) return { result: "refused", reason: "This link was already used, or it expired. Ask for a new one.", runId: t.runId };
    emit({
      runId: t.runId,
      from: "app",
      to: actor,
      kind: "response",
      label: `200: "Continue as ${t.username}?" (nothing spent yet)`,
      status: "pass",
      checks: [email.checkLinkOnGet(false)],
      payload: { page: "a button that POSTs the token; Referrer-Policy: same-origin, so the token never goes to another site as a Referer" },
    });
    return { result: "page", username: t.username, runId: t.runId };
  });
}

/** POST from the page's button. */
export function consumeLink(token: unknown, nonce: string | undefined, startSession: StartSession) {
  return step("email.link.consume", { "authscope.attack": "none" }, async (): Promise<LinkOutcome> => {
    const t = await findLink(token);
    if (!t) return { result: "refused", reason: "This link isn't valid. Ask for a new one." };
    emit({ runId: t.runId, from: "browser", to: "app", kind: "request", label: "POST /api/email/link/consume (the button)", payload: { token: masked(String(token)) } });
    return consume(t, nonce, "browser", startSession);
  });
}

/** The mail scanner in front of the inbox opens every link in new mail, to check it for malware. */
export function scanLinks(runId: string, username: unknown) {
  return step("email.attack.scanner", { "authscope.run": runId, "authscope.attack": "link-scanner" }, async () => {
    if (typeof username !== "string" || !(await passwordAccount(runId, username))) throw new FlowError(404, "No account by that name in this run: create one first.");
    const found = await newestMatching(runId, addressOf(runId, username), LINK_PATTERN);
    if (!found) throw new FlowError(409, "Send a magic link first: the scanner opens what arrives.");
    emit({
      runId,
      from: "mail",
      to: "mail",
      kind: "attack",
      label: "A mail scanner opens every link in the new message",
      status: "warn",
      payload: { who: "Safe Links, Mimecast, Proofpoint and the like: they follow links before the user sees the email", message: found.message.subject },
    });
    const outcome = await openLink(found.match[1], undefined, "mail");
    const burned = outcome.result === "signed-in";
    return { burned, outcome: outcome.result };
  });
}

/** Login CSRF: the attacker asks for a link to their own account and gets the victim to open it. */
export function attackerOwnLink(runId: string, s: LinkSettings) {
  return step("email.attack.own-link", { "authscope.run": runId, "authscope.attack": "login-csrf" }, async () => {
    await ensureDirectory(runId);
    emit({
      runId,
      from: "attacker",
      to: "attacker",
      kind: "attack",
      label: "Asks for a sign-in link to their own account, mallory",
      status: "warn",
      payload: { plan: "send it to you (\"your document is ready, click to view\"); if you're signed in as mallory, what you type next (a card, a file, a message) lands in the attacker's account" },
    });
    const sent = await sendMagicLink(runId, addressOf(runId, "mallory"), { ...s, leaky: false }, { from: "attacker", now: true });
    emit({
      runId,
      from: "attacker",
      to: "browser",
      kind: "attack",
      label: "Sends you mallory's link",
      status: "warn",
      payload: { link: sent.link ? sent.link.replace(/token=.*/, "token=…") : undefined, binding: sent.nonce ? "the binding cookie stayed in the attacker's browser" : "none" },
    });
    return { link: sent.link };
  });
}
