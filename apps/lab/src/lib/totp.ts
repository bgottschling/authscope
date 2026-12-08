// The authenticator-app lab: TOTP as a second factor on a password account.
// Set-up (a random secret, shown as a QR code, confirmed by typing a code
// back), sign-in (the password, then a code), recovery codes, and three
// attacks: guessing codes with the password in hand, replaying a code someone
// saw, and a leaked secrets table.

import { createHash, randomBytes, randomInt } from "node:crypto";
import * as otp from "@authscope/engine/otp";
import * as pw from "@authscope/engine/password";
import { config } from "./config";
import { emit } from "./events";
import { FlowError } from "./passkey";
import { open, seal } from "./secretbox";
import { describeSession } from "./session";
import {
  accountKey,
  claimTotpStep,
  confirmTotpFactor,
  createMfaTicket,
  deleteMfaTicket,
  hashToken,
  mfaTicket,
  passwordAccount,
  randomId,
  recordTicketFailure,
  recordTotpFailure,
  saveTotpFactor,
  smsFactor,
  totpFactor,
  totpFactorsInRun,
  useRecoveryCode,
  type MfaTicket,
  type PasswordAccount,
  type Session,
  type TotpFactor,
} from "./store";
import { markFailed, recordSignIn, step } from "./telemetry";

export type Throttle = otp.CodeThrottle;
export interface TotpSettings {
  encrypted: boolean;
  window: number;
  throttle: Throttle;
  replayProtection: boolean;
}

export const WINDOWS: readonly number[] = [0, 1, 10];
const THROTTLES: readonly Throttle[] = ["account", "attempt", "off"];

const ISSUER = "AuthScope lab";
const SECRET_BYTES = 20;
const RECOVERY_CODES = 10;
const RECOVERY = /^[a-z2-7]{5}-?[a-z2-7]{5}$/i;
const USERNAME = /^[A-Za-z0-9._-]{1,32}$/;
/** How fast the simulated attacker guesses: a modest script, spread over many connections. */
const GUESSES_PER_SECOND = 200;
/** Real guesses before the simulation takes over. */
const REAL_GUESSES = 12;

const THROTTLE_LABEL: Record<Throttle, string> = {
  account: "per account: 5 free, then waits double",
  attempt: `${otp.PER_ATTEMPT_LIMIT} per sign-in attempt`,
  off: "no limit",
};

const windowLabel = (w: number) => (w === 0 ? "the current code only" : `±${w} step${w === 1 ? "" : "s"} (${w * 30} s either way)`);
const slot = (drift: number) => (drift === 0 ? "T" : drift < 0 ? `T${drift}` : `T+${drift}`);
const aad = (runId: string, username: string) => accountKey(runId, username);

function settingsPayload(s: TotpSettings) {
  return {
    secretStorage: s.encrypted ? "encrypted (AES-256-GCM)" : "plain text",
    window: windowLabel(s.window),
    wrongCodes: THROTTLE_LABEL[s.throttle],
    replayProtection: s.replayProtection ? "on" : "off",
  };
}

export function parseSettings(b: { encrypted?: unknown; window?: unknown; throttle?: unknown; replayProtection?: unknown }): TotpSettings {
  return {
    encrypted: b.encrypted !== false,
    window: WINDOWS.includes(Number(b.window)) ? Number(b.window) : 1,
    throttle: THROTTLES.includes(b.throttle as Throttle) ? (b.throttle as Throttle) : "account",
    replayProtection: b.replayProtection !== false,
  };
}

function secretOf(f: TotpFactor, runId: string, username: string): Uint8Array {
  return otp.base32Decode(f.encrypted ? open(f.secret, aad(runId, username)) : f.secret);
}

function driftNote(drift: number): string {
  if (drift === 0) return "on time";
  const s = Math.abs(drift) * 30;
  return drift < 0 ? `a code from ${s} s ago: the phone's clock is behind, or it was typed slowly` : `a code from ${s} s ahead: the phone's clock is fast`;
}

/** How six digits come out of the secret and the time, step by step. */
function traceOf(t: otp.HotpTrace) {
  return {
    "1. counter: T as 8 bytes": t.counter,
    "2. HMAC-SHA1(secret, counter)": t.hmac,
    "3. offset: the last 4 bits": `${t.offset} (0x${t.hmac.slice(-1)})`,
    "4. the 4 bytes at that offset": t.slice,
    "5. as a number, top bit cleared": t.binary,
    "6. mod 1,000,000": t.code,
  };
}

function verificationPayload(r: otp.VerifyResult, typed: string, f: TotpFactor, now: number, result: string) {
  return {
    serverTime: new Date(now * 1000).toISOString(),
    timeStep: `T = floor(${Math.floor(now)} / 30) = ${r.current}`,
    accepted: f.window === 0 ? "T only" : `T-${f.window} to T+${f.window}`,
    expected: Object.fromEntries(r.candidates.map((c) => [slot(c.drift), c.code])),
    typed,
    result,
    lastUsedStep: f.lastUsedStep === undefined ? "none yet" : `${f.lastUsedStep}${f.lastUsedStep >= r.current - f.window ? " (still inside the window)" : ""}`,
    howTheCodeIsMade: r.ok ? traceOf(r.trace) : undefined,
  };
}

/** The signed-in password account: adding a factor needs a session, not just a name. */
export async function signedInAccount(runId: string, session: Session | undefined): Promise<PasswordAccount> {
  if (!session?.account || !session.method.startsWith("password")) {
    throw new FlowError(401, "Sign in with a password first: setting up an authenticator needs a signed-in session.");
  }
  if (!session.account.startsWith(`${runId}/`)) throw new FlowError(401, "That session belongs to another run. Sign in again here.");
  const account = await passwordAccount(runId, session.subject);
  if (!account) throw new FlowError(404, "That account is gone (accounts last a day). Create it again.");
  return account;
}

function recoveryCode(): string {
  const s = otp.base32Encode(randomBytes(7)).toLowerCase().slice(0, 10);
  return `${s.slice(0, 5)}-${s.slice(5)}`;
}

const hashRecovery = (c: string) => createHash("sha256").update(c.toLowerCase().replace("-", "")).digest("base64url");

// ---------- Set-up ----------

export function enrollTotp(runId: string, session: Session | undefined, s: TotpSettings) {
  return step("totp.enroll", { "authscope.run": runId }, async () => {
    const account = await signedInAccount(runId, session);
    emit({
      runId,
      from: "browser",
      to: "app",
      kind: "request",
      label: "POST /api/totp/enroll",
      payload: { account: account.username, serverSettings: settingsPayload(s), session: "signed in with the password: only the account's owner may add a factor" },
    });

    const secret = otp.base32Encode(randomBytes(SECRET_BYTES));
    emit({
      runId,
      from: "app",
      to: "app",
      kind: "note",
      label: "Generates a random 160-bit secret",
      status: "pass",
      checks: [otp.checkSecretLength(SECRET_BYTES)],
      payload: {
        secret: otp.groupBase32(secret),
        encoding: "base32 (A to Z, 2 to 7), so it can be typed by hand",
        note: "This secret is the whole factor: the server and the phone each keep a copy, and every code is computed from it and the time.",
      },
    });

    const stored = s.encrypted ? seal(secret, aad(runId, account.username)) : secret;
    await saveTotpFactor({ runId, username: account.username, secret: stored, encrypted: s.encrypted, window: s.window, throttle: s.throttle, replayProtection: s.replayProtection });
    emit({
      runId,
      from: "app",
      to: "database",
      kind: "request",
      label: "INSERT INTO totp_factors (not confirmed yet)",
      status: s.encrypted ? "pass" : "fail",
      checks: [otp.checkSecretStorage(s.encrypted)],
      payload: {
        stored,
        why: "Unlike a password, the secret can't be hashed: the server has to compute the same codes the phone does.",
        confirmed: "not yet: sign-in asks for codes only after one is typed back",
      },
    });

    const uri = otp.otpauthUri({ issuer: ISSUER, account: account.username, secret });
    emit({
      runId,
      from: "app",
      to: "browser",
      kind: "response",
      label: "200: an otpauth:// URI, drawn as a QR code",
      status: "pass",
      payload: { uri, note: "The QR code is the secret. Anyone who photographs it can make your codes forever, so it's shown once, during set-up." },
    });
    return { uri, secret, account: account.username, issuer: ISSUER, digits: 6, period: 30 };
  });
}

export function confirmTotp(runId: string, session: Session | undefined, code: unknown) {
  return step("totp.confirm", { "authscope.run": runId }, async () => {
    const account = await signedInAccount(runId, session);
    const f = await totpFactor(runId, account.username);
    if (!f) throw new FlowError(409, "Set up an authenticator first.");
    if (f.confirmedAt) throw new FlowError(409, "This authenticator is already confirmed. Set it up again to start over.");
    const typed = String(code ?? "").replace(/\s/g, "");
    emit({
      runId,
      from: "browser",
      to: "app",
      kind: "request",
      label: "POST /api/totp/confirm",
      payload: { code: typed, why: "Typing a code back proves the phone got the secret right, before sign-in depends on it." },
    });

    const now = Date.now() / 1000;
    const r = await otp.verifyTotp(secretOf(f, runId, account.username), typed, { now, window: f.window, lastUsedStep: f.lastUsedStep, replayProtection: f.replayProtection });
    if (!r.ok) {
      emit({ runId, from: "app", to: "browser", kind: "response", label: "400: that code doesn't match", status: "fail", payload: verificationPayload(r, typed, f, now, "no match") });
      throw new FlowError(400, r.reason === "format" ? "Type the 6 digits the app shows." : "That code doesn't match. Check the phone's clock, or scan the QR code again.");
    }

    await claimTotpStep(runId, account.username, r.step, true);
    const codes = Array.from({ length: RECOVERY_CODES }, recoveryCode);
    await confirmTotpFactor(runId, account.username, codes.map(hashRecovery));
    emit({
      runId,
      from: "app",
      to: "database",
      kind: "request",
      label: "Confirms the factor; stores 10 recovery codes, hashed",
      status: "pass",
      payload: {
        ...verificationPayload(r, typed, f, now, `matched ${slot(r.drift)}, ${driftNote(r.drift)}`),
        recoveryCodes: "SHA-256 of each: they're random, so a fast hash is enough, and the table alone doesn't give them away",
      },
    });
    emit({
      runId,
      from: "app",
      to: "browser",
      kind: "response",
      label: "200: authenticator on; 10 recovery codes, shown once",
      status: "pass",
      checks: [otp.checkWindow(f.window), otp.checkReplay(f.replayProtection), otp.checkCodeThrottling(f.throttle, { digits: 6, window: f.window }), otp.PHISHABLE],
      payload: { next: "Sign out and in again: after the password, the app asks for a code." },
    });
    return { recoveryCodes: codes };
  });
}

// ---------- Sign-in: the code step ----------

export async function newTicket(runId: string, username: string): Promise<string> {
  const ticket = randomId(32);
  await createMfaTicket(runId, username, hashToken(ticket), Date.now() + config.session.mfaSeconds * 1000);
  return ticket;
}

export type SecondFactor = "totp" | "sms";

/** The account's confirmed second factors, strongest first. */
export async function secondFactors(runId: string, username: string): Promise<SecondFactor[]> {
  const out: SecondFactor[] = [];
  if ((await totpFactor(runId, username))?.confirmedAt) out.push("totp");
  if ((await smsFactor(runId, username))?.confirmedAt) out.push("sms");
  return out;
}

/**
 * After a right password: if the account has a confirmed second factor, a
 * code is due, so no session starts yet. Returns the ticket for the code
 * step and the factors it accepts.
 */
export async function startSecondFactor(runId: string, username: string): Promise<{ ticket: string; factors: SecondFactor[] } | undefined> {
  const factors = await secondFactors(runId, username);
  return factors.length ? { ticket: await newTicket(runId, username), factors } : undefined;
}

type CodeAttempt =
  | { result: "ok"; drift?: number; r?: otp.VerifyResult; recoveryLeft?: number }
  | { result: "no-match" | "replay" | "format"; r?: otp.VerifyResult; failedCount: number; waitSeconds: number; ticketSpent: boolean }
  | { result: "throttled"; retryAfter: number }
  | { result: "no-ticket" };

/** One code against one ticket: the same path for a user and for the attacker's script. */
async function tryCode(ticket: string, code: string, now = Date.now() / 1000): Promise<{ t?: MfaTicket; f?: TotpFactor; a: CodeAttempt }> {
  const ticketHash = hashToken(ticket);
  const t = await mfaTicket(ticketHash);
  if (!t) return { a: { result: "no-ticket" } };
  const f = await totpFactor(t.runId, t.username);
  if (!f?.confirmedAt) return { t, a: { result: "no-ticket" } };
  // A throttled account is refused before the code is checked, or each guess would still say whether it was right.
  if (f.throttle === "account" && f.lockedUntil && f.lockedUntil > Date.now()) {
    return { t, f, a: { result: "throttled", retryAfter: Math.ceil((f.lockedUntil - Date.now()) / 1000) } };
  }

  const typed = code.replace(/\s/g, "");
  let r: otp.VerifyResult | undefined;
  let reason: "no-match" | "replay" | "format" = "no-match";
  if (RECOVERY.test(typed)) {
    const u = await useRecoveryCode(t.runId, t.username, hashRecovery(typed));
    if (u.used) {
      await deleteMfaTicket(ticketHash);
      return { t, f, a: { result: "ok", recoveryLeft: u.left } };
    }
  } else {
    r = await otp.verifyTotp(secretOf(f, t.runId, t.username), typed, { now, window: f.window, lastUsedStep: f.lastUsedStep, replayProtection: f.replayProtection });
    if (r.ok && (await claimTotpStep(t.runId, t.username, r.step, f.replayProtection))) {
      await deleteMfaTicket(ticketHash);
      return { t, f, a: { result: "ok", drift: r.drift, r } };
    }
    reason = r.ok ? "replay" : r.reason;
  }

  let failedCount = 0;
  let waitSeconds = 0;
  let ticketSpent = false;
  if (f.throttle === "account") {
    const x = await recordTotpFailure(t.runId, t.username, (n) => pw.delayAfter(n));
    failedCount = x.failedCount;
    waitSeconds = x.lockedUntil ? Math.ceil((x.lockedUntil - Date.now()) / 1000) : 0;
  } else if (f.throttle === "attempt") {
    failedCount = await recordTicketFailure(ticketHash);
    if (failedCount >= otp.PER_ATTEMPT_LIMIT) {
      await deleteMfaTicket(ticketHash);
      ticketSpent = true;
    }
  }
  return { t, f, a: { result: reason, r, failedCount, waitSeconds, ticketSpent } };
}

export function verifySecondFactor(
  i: { runId: string; ticket: string | undefined; code: unknown },
  startSession: (s: Omit<Session, "idHash" | "createdAt" | "expiresAt">) => Promise<Session>,
) {
  return step("totp.verify", { "authscope.run": i.runId, "authscope.attack": "none" }, async () => {
    const typed = String(i.code ?? "").replace(/\s/g, "");
    const isRecovery = RECOVERY.test(typed);
    emit({
      runId: i.runId,
      from: "browser",
      to: "app",
      kind: "request",
      label: "POST /api/totp/verify",
      payload: {
        code: isRecovery ? `${typed.slice(0, 2)}•••-••••• (a recovery code)` : typed,
        cookie: i.ticket ? `${config.session.mfaCookie}: the password step passed; there's no session yet` : "none: the password step hasn't happened",
      },
    });
    const now = Date.now() / 1000;
    const { t, f, a } = i.ticket ? await tryCode(i.ticket, typed, now) : { t: undefined, f: undefined, a: { result: "no-ticket" as const } };

    if (a.result === "no-ticket" || !t || !f) {
      emit({ runId: i.runId, from: "app", to: "browser", kind: "response", label: "401: no code step in progress", status: "fail" });
      throw new FlowError(401, "The code step expired or was used up. Sign in with your password again.");
    }

    if (a.result === "throttled") {
      markFailed("throttled");
      recordSignIn("totp", "rejected");
      emit({
        runId: i.runId,
        from: "app",
        to: "browser",
        kind: "response",
        label: `429: too many wrong codes, wait ${a.retryAfter}s`,
        status: "warn",
        checks: [otp.checkCodeThrottling("account", { digits: 6, window: f.window })],
        payload: { "Retry-After": a.retryAfter, note: "The code wasn't checked at all: a throttled account answers the same either way." },
      });
      throw new FlowError(429, `Too many wrong codes for this account. Try again in ${a.retryAfter} s.`, { "Retry-After": String(a.retryAfter) });
    }

    if (a.result === "ok") {
      emit({
        runId: i.runId,
        from: "app",
        to: "database",
        kind: "request",
        label: a.recoveryLeft !== undefined ? "Spends a recovery code" : "Checks the code against the secret and the time",
        status: "pass",
        payload:
          a.recoveryLeft !== undefined
            ? { recoveryCode: "matched an unused one's hash; now marked used", left: a.recoveryLeft }
            : { ...verificationPayload(a.r!, typed, f, now, `matched ${slot(a.drift!)}, ${driftNote(a.drift!)}`), recorded: "last_used_step, so this code can't be used again" },
      });
      const session = await startSession({ method: "password+totp", subject: t.username, verifiedPerson: false, account: accountKey(t.runId, t.username) });
      recordSignIn("totp", "success");
      emit({
        runId: i.runId,
        from: "app",
        to: "browser",
        kind: "response",
        label: `Signed in as ${t.username} with a password and a code (Set-Cookie: session)`,
        status: "pass",
        checks: [otp.PHISHABLE],
        payload: describeSession(session),
      });
      return { user: t.username, recoveryCodesLeft: a.recoveryLeft };
    }

    markFailed(a.result === "replay" ? "code already used" : "wrong code");
    recordSignIn("totp", "rejected");
    emit({
      runId: i.runId,
      from: "app",
      to: "database",
      kind: "request",
      label: a.result === "replay" ? "Checks the code: right, but already used" : "Checks the code against the secret and the time",
      status: "fail",
      checks: a.result === "replay" ? [otp.checkReplay(true)] : undefined,
      payload: {
        ...(a.r ? verificationPayload(a.r, typed, f, now, a.result === "replay" ? "matched a step that was already used" : "no match") : { recoveryCode: "no unused code matches" }),
        serverSideOnly:
          f.throttle === "account"
            ? { wrongInARow: a.failedCount, nextTryAllowedIn: `${a.waitSeconds}s` }
            : f.throttle === "attempt"
              ? { wrongThisAttempt: `${a.failedCount} of ${otp.PER_ATTEMPT_LIMIT}`, then: "the attempt ends, and a new sign-in starts the count over" }
              : { limit: "none" },
      },
    });
    const message = a.result === "replay" ? "That code was already used. Wait for the next one." : a.ticketSpent ? "Too many wrong codes. Sign in with your password again." : "Wrong code.";
    emit({ runId: i.runId, from: "app", to: "browser", kind: "response", label: `401: ${message.replace(/\.$/, "").toLowerCase()}`, status: "fail" });
    throw new FlowError(401, message);
  });
}

// ---------- Attacks ----------

async function targetFactor(runId: string, username: unknown): Promise<{ account: PasswordAccount; f: TotpFactor }> {
  if (typeof username !== "string" || !USERNAME.test(username)) throw new FlowError(400, "Name the account to attack.");
  const account = await passwordAccount(runId, username);
  if (!account) throw new FlowError(404, "No account by that name in this run: create one first.");
  const f = await totpFactor(runId, username);
  if (!f?.confirmedAt) throw new FlowError(409, `${account.username} has no confirmed authenticator. Set one up and type a code back first.`);
  return { account, f };
}

/**
 * Random guesses against a fast-forwarded clock: the secret's real codes, step
 * by step, at a steady rate. Gives up after 20 times the expected guesses,
 * where the chance of still missing is about e^-20.
 */
async function simulateGuessing(secret: Uint8Array, window: number, restartEvery?: number) {
  const start = Date.now() / 1000;
  const limit = 20 * otp.expectedGuesses({ digits: 6, window });
  let curStep = -1;
  let valid = new Map<string, number>();
  let restarts = 0;
  for (let guesses = 1; guesses <= limit; guesses++) {
    // Each restart costs one more request: the password sign-in that opens a new attempt.
    if (restartEvery && guesses % restartEvery === 0) restarts++;
    const t = start + (guesses + restarts) / GUESSES_PER_SECOND;
    const s = otp.timeStep(t);
    if (s !== curStep) {
      curStep = s;
      valid = new Map();
      for (let d = -window; d <= window; d++) valid.set((await otp.hotp(secret, s + d)).code, d);
    }
    const guess = String(randomInt(0, 1_000_000)).padStart(6, "0");
    const drift = valid.get(guess);
    if (drift !== undefined) return { found: true as const, guesses, seconds: t - start, code: guess, drift, restarts };
  }
  return { found: false as const, guesses: limit, seconds: (limit + restarts) / GUESSES_PER_SECOND, restarts };
}

/** The attacker has the password and scripts the code step. */
export function guessCodes(runId: string, username: unknown) {
  return step("totp.attack.guess", { "authscope.run": runId, "authscope.attack": "code-guessing" }, async () => {
    const { account, f } = await targetFactor(runId, username);
    const space = { digits: 6, window: f.window };
    emit({
      runId,
      from: "attacker",
      to: "app",
      kind: "attack",
      label: `Has ${account.username}'s password; now guesses the code`,
      status: "warn",
      payload: {
        thePassword: "from credential stuffing, a leak or a phishing page: the second factor is there for exactly this",
        odds: `${otp.validCodes(space)} valid ${otp.validCodes(space) === 1 ? "code" : "codes"} out of 1,000,000 at any moment: about 1 in ${otp.expectedGuesses(space).toLocaleString("en-US")} per guess`,
        server: THROTTLE_LABEL[f.throttle],
      },
    });

    let ticket = await newTicket(runId, account.username);
    emit({ runId, from: "app", to: "attacker", kind: "response", label: "Password accepted: the code step begins (no session yet)", status: "warn" });

    let guesses = 0;
    let restarted = false;
    let last: CodeAttempt | undefined;
    while (guesses < REAL_GUESSES) {
      const code = String(randomInt(0, 1_000_000)).padStart(6, "0");
      last = (await tryCode(ticket, code)).a;
      if (last.result === "throttled" || last.result === "no-ticket") break;
      guesses++;
      recordSignIn("totp", last.result === "ok" ? "success" : "failure", undefined, "code-guessing");
      if (last.result === "ok") break;
      if (guesses <= 3) {
        emit({ runId, from: "attacker", to: "app", kind: "attack", label: `Guess ${guesses}: ${code}`, status: "info" });
        emit({ runId, from: "app", to: "attacker", kind: "response", label: "401: wrong code", status: "pass" });
      }
      if (last.ticketSpent) {
        emit({ runId, from: "app", to: "attacker", kind: "response", label: `401 after ${guesses} wrong codes: "sign in with your password again"`, status: "pass" });
        ticket = await newTicket(runId, account.username);
        restarted = true;
        emit({
          runId,
          from: "attacker",
          to: "app",
          kind: "attack",
          label: `Signs in again with the password: a new attempt, a new count of ${otp.PER_ATTEMPT_LIMIT}`,
          status: "fail",
          checks: [otp.checkCodeThrottling("attempt", space)],
        });
        break;
      }
    }

    if (last?.result === "ok") {
      emit({ runId, from: "app", to: "attacker", kind: "response", label: `200: a lucky guess, account taken over on guess ${guesses}`, status: "fail", checks: [otp.checkCodeThrottling(f.throttle, space)] });
      return { takenOver: true, guesses };
    }

    if (last?.result === "throttled") {
      const day = otp.guessesWithin(86_400);
      const year = otp.guessesWithin(365 * 86_400);
      emit({
        runId,
        from: "app",
        to: "attacker",
        kind: "response",
        label: `429 after ${guesses} wrong codes: wait ${last.retryAfter}s, and every miss doubles it`,
        status: "pass",
        checks: [otp.checkCodeThrottling("account", space)],
        payload: {
          guessesADay: day,
          chanceInADay: otp.formatChance(otp.guessChance(day, space)),
          chanceInAYear: otp.formatChance(otp.guessChance(year, space)),
          sideEffect: "The real user waits too. A burst of wrong codes also means the password is already known: worth an alert and a forced password change.",
        },
      });
      return { takenOver: false, throttled: true, guesses };
    }

    emit({
      runId,
      from: "attacker",
      to: "app",
      kind: "attack",
      label: `Keeps going at ${GUESSES_PER_SECOND} guesses a second (simulated)`,
      status: "warn",
      payload: {
        simulation: "Hundreds of thousands of real requests would take the lab half an hour. The rest runs the same comparison against a fast-forwarded clock: this secret's real codes, step by step.",
        restarts: restarted ? `a fresh password sign-in every ${otp.PER_ATTEMPT_LIMIT} wrong codes` : undefined,
      },
    });
    const sim = await simulateGuessing(secretOf(f, runId, account.username), f.window, f.throttle === "attempt" ? otp.PER_ATTEMPT_LIMIT : undefined);
    recordSignIn("totp", sim.found ? "success" : "failure", undefined, "code-guessing");
    const total = guesses + sim.guesses;
    const checks = [otp.checkCodeThrottling(f.throttle, space), ...(f.window > 1 ? [otp.checkWindow(f.window)] : [])];
    if (!sim.found) {
      emit({ runId, from: "app", to: "attacker", kind: "response", label: `No luck in ${total.toLocaleString("en-US")} guesses (very unlikely)`, status: "warn", checks });
      return { takenOver: false, guesses: total, simulated: true };
    }
    emit({
      runId,
      from: "app",
      to: "attacker",
      kind: "response",
      label: `200: account taken over after ${total.toLocaleString("en-US")} guesses, ${pw.formatLongDuration(sim.seconds)} in`,
      status: "fail",
      checks,
      payload: {
        rate: `${GUESSES_PER_SECOND} guesses a second`,
        matched: `${sim.code}, the code for ${slot(sim.drift)} at that moment`,
        passwordSignIns: restarted ? sim.restarts + 1 : 1,
        expected: `about ${otp.expectedGuesses(space).toLocaleString("en-US")} guesses on average (${pw.formatLongDuration(otp.expectedGuesses(space) / GUESSES_PER_SECOND)} at this rate)`,
        lesson:
          f.throttle === "attempt"
            ? "Microsoft's sign-in had this flaw until 2024 (AuthQuake): 10 tries per session, unlimited new sessions, and no alert to the user. Count wrong codes per account."
            : "Six digits are only a million possibilities. Without a limit, the second factor is a matter of time.",
      },
    });
    return { takenOver: true, guesses: total, simulated: true, seconds: sim.seconds };
  });
}

/** The attacker saw the code the user typed and sends it again, inside its window. */
export function replayCode(runId: string, username: unknown) {
  return step("totp.attack.replay", { "authscope.run": runId, "authscope.attack": "code-replay" }, async () => {
    const { account, f } = await targetFactor(runId, username);
    const current = otp.timeStep(Date.now() / 1000);
    if (f.lastUsedStep === undefined || f.lastUsedStep < current - f.window) {
      throw new FlowError(409, `Sign in with a code first: the attacker replays the one you typed while it's still valid (up to ${(2 * f.window + 1) * 30} s).`);
    }
    const code = (await otp.hotp(secretOf(f, runId, account.username), f.lastUsedStep)).code;
    const validFor = (f.lastUsedStep + f.window + 1) * 30 - Math.floor(Date.now() / 1000);
    emit({
      runId,
      from: "attacker",
      to: "attacker",
      kind: "attack",
      label: `Saw the code ${account.username} just typed: ${code}`,
      status: "warn",
      payload: { how: "over a shoulder, from a screen recording, or relayed by a phishing page", stillValid: `about ${validFor} more seconds (window ${windowLabel(f.window)})` },
    });
    const ticket = await newTicket(runId, account.username);
    emit({ runId, from: "attacker", to: "app", kind: "attack", label: `Signs in with the password, then sends ${code}`, status: "warn" });
    const { a } = await tryCode(ticket, code);
    if (a.result === "ok") {
      recordSignIn("totp", "success", undefined, "code-replay");
      emit({
        runId,
        from: "app",
        to: "attacker",
        kind: "response",
        label: "200: the same code worked twice, account taken over",
        status: "fail",
        checks: [otp.checkReplay(false)],
        payload: { lesson: "RFC 6238 says a verifier must not accept a code a second time. Remember the last step used, and update it atomically." },
      });
      return { takenOver: true };
    }
    recordSignIn("totp", "failure", undefined, "code-replay");
    emit({
      runId,
      from: "app",
      to: "attacker",
      kind: "response",
      label: a.result === "replay" ? "401: that code was already used" : `401: refused (${a.result})`,
      status: "pass",
      checks: a.result === "replay" ? [otp.checkReplay(true)] : undefined,
      payload: { stillTrue: "A phishing page that relays the code before the user's own request arrives gets in anyway: replay protection only stops a second use." },
    });
    return { takenOver: false };
  });
}

/** The secrets table leaks: plain text secrets make codes forever. */
export function leakSecrets(runId: string, username: unknown) {
  return step("totp.attack.leak", { "authscope.run": runId, "authscope.attack": "secret-leak" }, async () => {
    const rows = await totpFactorsInRun(runId);
    if (rows.length === 0) throw new FlowError(409, "No authenticators in this run yet: set one up first.");
    emit({
      runId,
      from: "attacker",
      to: "database",
      kind: "attack",
      label: "Copies the totp_factors table (SQL injection, a stolen backup)",
      status: "warn",
      payload: { rows: rows.map((r) => ({ username: r.username, encrypted: r.encrypted, secret: r.secret })) },
    });
    const wanted = typeof username === "string" ? username.toLowerCase() : "";
    const victim = rows.find((r) => r.username.toLowerCase() === wanted) ?? rows[0]!;
    if (!victim.encrypted) {
      const now = Date.now() / 1000;
      const code = (await otp.totp(otp.base32Decode(victim.secret), now)).code;
      recordSignIn("totp", "success", undefined, "secret-leak");
      emit({
        runId,
        from: "attacker",
        to: "attacker",
        kind: "attack",
        label: `Makes ${victim.username}'s current code: ${code}, the same one the phone shows`,
        status: "fail",
        checks: [otp.checkSecretStorage(false)],
        payload: {
          changesIn: `${otp.secondsLeft(now)} s, and the attacker can make the next one too`,
          lesson: "Add the password from any leak and the account is theirs, for as long as this secret stays enrolled. Only a new secret fixes it: every affected user sets up their app again.",
        },
      });
      return { exposed: true, username: victim.username, code };
    }
    emit({
      runId,
      from: "attacker",
      to: "attacker",
      kind: "attack",
      label: `Ciphertext only for ${victim.username}: the key isn't in the database`,
      status: "pass",
      checks: [otp.checkSecretStorage(true)],
      payload: {
        stored: victim.secret,
        key: "derived (HKDF-SHA256) from the app's SESSION_SECRET, which lives in a Kubernetes Secret, not in Postgres",
        boundToTheRow: "the account is the cipher's additional data, so a ciphertext pasted onto another row won't decrypt",
        stillTrue: "Whoever takes over the app server can read both. A KMS or HSM narrows that; passkeys remove it: the server keeps only a public key.",
      },
    });
    return { exposed: false, username: victim.username };
  });
}
