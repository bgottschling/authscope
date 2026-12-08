// The email lab, part two: password reset. A link by email, a page that sets
// a new password, and the ways resets go wrong: a link built from the Host
// header (the attacker's host gets the token), links that work more than once
// or for days, sessions that survive the reset, and answers that say which
// accounts exist.

import { randomBytes } from "node:crypto";
import * as email from "@authscope/engine/email";
import * as pw from "@authscope/engine/password";
import type { Check } from "@authscope/engine";
import { config } from "./config";
import { deliver, recipient } from "./email";
import { emit } from "./events";
import { addressOf, newestMatching } from "./mail";
import { FlowError } from "./passkey";
import { ensureDirectory, median, PROBES, toStored } from "./password";
import { mac } from "./secretbox";
import {
  accountKey,
  cancelEmailTokens,
  countAccountSessions,
  emailToken,
  endAccountSessions,
  passwordAccount,
  randomId,
  saveEmailToken,
  setPassword,
  spendEmailToken,
} from "./store";
import { recordSignIn, step } from "./telemetry";

export interface ResetSettings {
  leaky: boolean;
  /** Build the link from the request's Host header instead of the configured URL. */
  linkFromHost: boolean;
  /** Single use and 30 minutes; otherwise reusable for 7 days. */
  singleUse: boolean;
  /** End the account's sessions when the password changes. */
  signOutEverywhere: boolean;
}

const SHORT_MINUTES = 30;
const LONG_MINUTES = 7 * 24 * 60;
/** The host an attacker puts in the Host header. */
export const ATTACKER_HOST = "authscope-reset.attacker.test";
const RESET_PATTERN = /(https?:\/\/[^\s/]+)\/reset\?token=([A-Za-z0-9_-]+)/;

const masked = (token: string) => `${token.slice(0, 6)}…${token.slice(-4)}`;
const resetHash = (token: string) => mac(`reset/${token}`);

export function requestReset(runId: string, who: unknown, s: ResetSettings, req: { host?: string; proto?: string; from?: "browser" | "attacker"; now?: boolean } = {}) {
  return step("password.reset.request", { "authscope.run": runId }, async () => {
    const from = req.from ?? "browser";
    emit({
      runId,
      from,
      to: "app",
      kind: from === "attacker" ? "attack" : "request",
      label: "POST /api/password/reset",
      status: from === "attacker" ? "warn" : undefined,
      payload: {
        email: String(who ?? ""),
        headers: s.linkFromHost || from === "attacker" ? { Host: req.host ?? new URL(config.publicUrl).host } : undefined,
        serverSettings: {
          link: s.linkFromHost ? "built from the request's Host header" : "built from PUBLIC_URL",
          lifetime: s.singleUse ? `single use, ${SHORT_MINUTES} minutes` : "reusable, 7 days",
          afterReset: s.signOutEverywhere ? "sign out everywhere" : "other sessions stay",
        },
      },
    });
    const r = await recipient(runId, who, "Password reset", s.leaky);
    if (!r) return { sent: true };

    // The token and the email. A leaky server does this before answering;
    // a careful one answers first and queues it, so a real account takes no
    // longer to answer than a made-up one.
    const work = async () => {
      // A new request voids the links before it, when links are single use.
      if (s.singleUse) await cancelEmailTokens(runId, r.account.username, "reset");
      const token = randomId(32);
      const minutes = s.singleUse ? SHORT_MINUTES : LONG_MINUTES;
      await saveEmailToken({
        tokenHash: resetHash(token),
        runId,
        username: r.account.username,
        purpose: "reset",
        oneClick: false,
        singleUse: s.singleUse,
        signOutAll: s.signOutEverywhere,
        expiresAt: Date.now() + minutes * 60_000,
      });
      const base = s.linkFromHost && req.host ? `${req.proto ?? "https"}://${req.host}` : config.publicUrl;
      const link = `${base}/reset?token=${token}`;
      const linkCheck = email.checkResetLinkOrigin(link, config.publicUrl);
      emit({
        runId,
        from: "app",
        to: "database",
        kind: "request",
        label: "INSERT INTO email_tokens (a reset link)",
        status: linkCheck.status === "fail" || !s.singleUse ? "fail" : "pass",
        checks: [linkCheck, email.checkResetToken(s.singleUse, minutes)],
        payload: { link: link.replace(token, masked(token)), stored: "HMAC of the token, never the token", base: s.linkFromHost ? `from the Host header: ${req.host ?? "(none)"}` : "from PUBLIC_URL" },
      });
      await deliver(
        runId,
        {
          to: r.to,
          subject: "Reset your AuthScope lab password",
          text: `Someone asked to reset the password for ${r.account.username}. To choose a new one, open:\n\n${link}\n\n${s.singleUse ? `The link works once, for ${SHORT_MINUTES} minutes.` : "The link works for 7 days."} If you didn't ask, ignore this email: your password stays as it is.\n\n(The lab sent this to its own mail catcher. Nothing left the machine.)`,
          what: "the reset link",
        },
        true,
      );
    };
    if (s.leaky || req.now) await work();
    else void work().catch((e) => console.error(JSON.stringify({ level: "error", msg: "reset email failed", error: (e as Error).message })));
    emit({
      runId,
      from: "app",
      to: from,
      kind: "response",
      label: s.leaky ? `200: reset link sent to ${r.to}` : "202: if an account exists, an email is on its way",
      status: s.leaky ? "warn" : "pass",
      checks: [email.checkUniformAnswer(s.leaky, "Password reset")],
    });
    return { sent: true, to: s.leaky ? r.to : undefined };
  });
}

/** The reset page's form: a new password for the link's account. No session: the user signs in after. */
export function completeReset(token: unknown, password: unknown, opts: { from?: "browser" | "attacker"; currentSession?: string } = {}) {
  return step("password.reset.complete", {}, async () => {
    const from = opts.from ?? "browser";
    const valid = typeof token === "string" && /^[A-Za-z0-9_-]{20,64}$/.test(token);
    const t = valid ? await emailToken(resetHash(token)) : undefined;
    if (!t || t.purpose !== "reset") throw new FlowError(400, "This reset link isn't valid. Ask for a new one.");
    const runId = t.runId;
    emit({
      runId,
      from,
      to: "app",
      kind: from === "attacker" ? "attack" : "request",
      label: "POST /api/password/reset/complete",
      status: from === "attacker" ? "warn" : undefined,
      payload: { token: masked(token as string), password: typeof password === "string" ? `${"•".repeat(Math.min(password.length, 12))} (${password.length} characters)` : "none" },
    });
    if (t.expiresAt < Date.now()) {
      emit({ runId, from: "app", to: from, kind: "response", label: "400: the link expired", status: "pass" });
      throw new FlowError(400, "This reset link expired. Ask for a new one.");
    }
    if (typeof password !== "string" || password.length === 0 || password.length > 256) throw new FlowError(400, "Type a new password.");

    const policy = pw.checkPasswordPolicy(password, { username: t.username });
    const refused = policy.find((c) => c.status === "fail");
    if (refused) {
      emit({ runId, from: "app", to: from, kind: "response", label: "422: password refused", status: "fail", checks: policy });
      throw new FlowError(422, `Password refused (${refused.ruleId}): ${refused.detail}.`);
    }
    if (!(await spendEmailToken(t.tokenHash))) {
      emit({ runId, from: "app", to: from, kind: "response", label: "410: this link was already used", status: "pass", checks: [email.checkResetToken(true, SHORT_MINUTES)] });
      throw new FlowError(410, "This reset link was already used. Ask for a new one.");
    }

    const account = await passwordAccount(runId, t.username);
    if (!account) throw new FlowError(404, "That account is gone (accounts last a day).");
    await setPassword(runId, t.username, await toStored(account.storage, password));
    const voided = t.singleUse ? await cancelEmailTokens(runId, t.username, "reset") : 0;
    const key = accountKey(runId, t.username);
    const others = await countAccountSessions(key);
    const ended = t.signOutAll ? await endAccountSessions(key) : 0;
    const checks: Check[] = [email.checkResetToken(t.singleUse, t.singleUse ? SHORT_MINUTES : LONG_MINUTES), email.checkSessionsAfterReset(t.signOutAll, t.signOutAll ? ended : others)];
    emit({
      runId,
      from: "app",
      to: "database",
      kind: "request",
      label: `UPDATE password_accounts: a new password for ${t.username}`,
      status: checks.some((c) => c.status === "fail") ? "fail" : "pass",
      checks,
      payload: {
        storage: account.storage,
        link: t.singleUse ? "spent" : "still works: it's reusable",
        otherResetLinks: voided ? `${voided} voided` : "none open",
        sessions: t.signOutAll ? `${ended} ended` : `${others} still signed in`,
        alsoCleared: "the wrong-password count and any wait",
      },
    });
    emit({
      runId,
      from: "app",
      to: from,
      kind: "response",
      label: "200: password changed; sign in with the new one",
      status: from === "attacker" ? "fail" : "pass",
      payload: { session: "none: a reset link alone never signs anyone in, so a stolen link doesn't hand over a session", notify: "a real app also emails the owner: \"your password was changed\"" },
    });
    return { username: t.username, sessionsEnded: ended, sessionsLeft: t.signOutAll ? 0 : others };
  });
}

// ---------- Attacks ----------

async function target(runId: string, username: unknown) {
  if (typeof username !== "string" || !/^[A-Za-z0-9._-]{1,32}$/.test(username)) throw new FlowError(400, "Name the account to attack.");
  const account = await passwordAccount(runId, username);
  if (!account) throw new FlowError(404, "No account by that name in this run: create one first.");
  return account;
}

/** Host header poisoning: the reset email carries a link to the attacker's host. */
export function poisonResetLink(runId: string, username: unknown, s: ResetSettings) {
  return step("password.attack.host-header", { "authscope.run": runId, "authscope.attack": "reset-host-header" }, async () => {
    const victim = await target(runId, username);
    const to = addressOf(runId, victim.username);
    emit({
      runId,
      from: "attacker",
      to: "attacker",
      kind: "attack",
      label: `Asks for ${victim.username}'s reset with Host: ${ATTACKER_HOST}`,
      status: "warn",
      payload: { how: "the same request a user sends, with the Host (or X-Forwarded-Host) header changed: no access to anything needed" },
    });
    await requestReset(runId, to, { ...s, leaky: false }, { host: ATTACKER_HOST, proto: "https", from: "attacker", now: true });
    const found = await newestMatching(runId, to, RESET_PATTERN);
    if (!found) throw new FlowError(500, "The reset email didn't arrive in the inbox.");
    const [, origin, token] = found.match;
    if (origin !== config.publicUrl) {
      emit({
        runId,
        from: "mail",
        to: "browser",
        kind: "attack",
        label: `${victim.username} gets a genuine email whose link points at ${new URL(origin!).host}`,
        status: "fail",
        checks: [email.checkResetLinkOrigin(`${origin}/reset`, config.publicUrl)],
        payload: { from: config.mail.from, why: "it's the real site's email, sent by the real site: nothing about it looks wrong" },
      });
      emit({ runId, from: "browser", to: "attacker", kind: "attack", label: `${victim.username} clicks: the browser sends the token to the attacker's server`, status: "fail", payload: { request: `GET /reset?token=${masked(token!)} Host: ${ATTACKER_HOST}` } });
      await completeReset(token, `attacker ${randomBytes(9).toString("base64url")} chosen`, { from: "attacker" });
      recordSignIn("password", "success", undefined, "reset-host-header");
      emit({ runId, from: "attacker", to: "app", kind: "attack", label: `Signs in as ${victim.username} with a password of their choosing`, status: "fail", payload: { lesson: "Build links from configuration (PUBLIC_URL), never from the request. And check Host against an allow-list at the edge." } });
      return { takenOver: true, link: origin };
    }
    emit({
      runId,
      from: "mail",
      to: "attacker",
      kind: "response",
      label: "The link points at the real site: the attacker never sees the token",
      status: "pass",
      checks: [email.checkResetLinkOrigin(`${origin}/reset`, config.publicUrl)],
      payload: { sideEffect: `${victim.username} got an unexpected reset email; ignoring it is safe, the password didn't change` },
    });
    return { takenOver: false, link: origin };
  });
}

/** An old reset email, read later from a breached mailbox, a proxy log or browser history. */
export function replayResetLink(runId: string, username: unknown) {
  return step("password.attack.reset-replay", { "authscope.run": runId, "authscope.attack": "reset-replay" }, async () => {
    const victim = await target(runId, username);
    const found = await newestMatching(runId, addressOf(runId, victim.username), RESET_PATTERN);
    if (!found) throw new FlowError(409, "No reset email in this account's inbox yet: ask for a reset first (and use it, to see whether it works twice).");
    const token = found.match[2]!;
    emit({
      runId,
      from: "attacker",
      to: "attacker",
      kind: "attack",
      label: `Finds ${victim.username}'s reset email from ${new Date(found.message.at).toLocaleTimeString("en-US")}`,
      status: "warn",
      payload: { where: "a mailbox breached later, a forwarded email, a proxy that logs URLs, shared browser history" },
    });
    try {
      await completeReset(token, `attacker ${randomBytes(9).toString("base64url")} chosen`, { from: "attacker" });
    } catch (e) {
      if (e instanceof FlowError && [400, 410].includes(e.status)) return { takenOver: false, reason: e.message };
      throw e;
    }
    recordSignIn("password", "success", undefined, "reset-replay");
    return { takenOver: true };
  });
}

/** Probes likely addresses through the reset form: the answers, and their timing, say which exist. */
export function enumerateByReset(runId: string, leaky: boolean) {
  return step("password.attack.reset-enumeration", { "authscope.run": runId, "authscope.attack": "enumeration" }, async () => {
    await ensureDirectory(runId);
    emit({
      runId,
      from: "attacker",
      to: "app",
      kind: "attack",
      label: `Asks for a reset for ${PROBES.length} likely addresses`,
      status: "warn",
      payload: { probes: PROBES.map((p) => addressOf(runId, p)), server: leaky ? "leaky: says when there's no account, and sends before answering" : "one answer for all, and mail sent after answering" },
    });
    const settings: ResetSettings = { leaky, linkFromHost: false, singleUse: true, signOutEverywhere: true };
    const results: { name: string; exists: boolean; answer: string; ms: number }[] = [];
    for (const name of PROBES) {
      const started = performance.now();
      let answer = "202 If an account exists, an email is on its way";
      try {
        const r = await requestReset(runId, addressOf(runId, name), settings, { from: "attacker" });
        if (r.to) answer = "200 Reset link sent";
      } catch (e) {
        if (!(e instanceof FlowError)) throw e;
        answer = `${e.status} ${e.message.replace(/\.$/, "")}`;
      }
      results.push({ name, exists: !!(await passwordAccount(runId, name)), answer, ms: performance.now() - started });
    }
    const byAnswer = leaky ? results.filter((r) => !r.answer.startsWith("404")).map((r) => r.name) : [];
    const unknownMs = median(results.filter((r) => !r.exists).map((r) => r.ms));
    const realMs = median(results.filter((r) => r.exists).map((r) => r.ms));
    const timingLeaks = Math.abs(realMs - unknownMs) > Math.max(5, 0.25 * Math.max(realMs, unknownMs));
    const found = [...new Set([...byAnswer, ...(timingLeaks ? results.filter((r) => r.exists).map((r) => r.name) : [])])];
    emit({
      runId,
      from: "app",
      to: "attacker",
      kind: "response",
      label: found.length ? `The attacker learns ${found.length} real accounts: ${found.join(", ")}` : "The answers give nothing away",
      status: found.length ? "fail" : "pass",
      checks: [
        email.checkUniformAnswer(leaky, "Password reset"),
        {
          id: "timing",
          label: "Response time doesn't depend on the account",
          status: timingLeaks ? "fail" : "pass",
          detail: `unknown addresses answered in ${unknownMs.toFixed(0)} ms, real ones in ${realMs.toFixed(0)} ms${timingLeaks ? ": sending the email before answering gives it away" : ""}`,
          ruleId: timingLeaks ? "PW-05" : undefined,
        },
      ],
      payload: { answers: Object.fromEntries(results.map((r) => [r.name, `${r.answer}, ${r.ms.toFixed(0)} ms`])), sideEffect: "every real account just got a reset email it didn't ask for" },
    });
    return { found, leaky };
  });
}
