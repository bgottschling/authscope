// The passwords lab: create an account and sign in with a password, under
// server settings the learner picks (how it's stored, whether the policy and
// throttling are on), and the two attacks a password invites: a leaked table
// cracked offline, and guessing online.
//
// Accounts live in one run only and are swept after a day: the lab stores a
// password in plain text if asked to, so the page says never to use a real one.

import { argon2, createHash, randomBytes, timingSafeEqual } from "node:crypto";
import type { Check } from "@authscope/engine";
import * as pw from "@authscope/engine/password";
import { config } from "./config";
import { emit } from "./events";
import { FlowError } from "./passkey";
import { describeSession } from "./session";
import {
  accountKey,
  createPasswordAccount,
  passwordAccount,
  passwordAccountsInRun,
  recordPasswordFailure,
  resetPasswordFailures,
  type PasswordAccount,
  type Session,
} from "./store";
import { markFailed, recordSignIn, step } from "./telemetry";
import { secondFactors, startSecondFactor } from "./totp";

/** True when the account has a confirmed second factor: a right password alone doesn't sign in. */
async function hasSecondFactor(runId: string, username: string): Promise<boolean> {
  return (await secondFactors(runId, username)).length > 0;
}

const SECOND_FACTOR: Check = {
  id: "second-factor",
  label: "A second factor stops a known password",
  status: "pass",
  detail: "the account has a second factor: the attacker reaches the code step and no further",
};

export type Storage = pw.StorageScheme;
export const STORAGES: readonly Storage[] = ["argon2id", "sha256", "plain"];

const PARAMS = pw.OWASP_ARGON2ID;
const USERNAME = /^[A-Za-z0-9._-]{1,32}$/;
const MAX_PASSWORD_LENGTH = 256;
const STORAGE_LABEL: Record<Storage, string> = {
  argon2id: "Argon2id (19 MiB, 2 passes, random salt)",
  sha256: "SHA-256, no salt",
  plain: "plain text",
};

// ---------- Hashing ----------

function argon2id(password: string, salt: Uint8Array, p: pw.Argon2Params = PARAMS): Promise<Buffer> {
  return new Promise((resolve, reject) =>
    argon2(
      "argon2id",
      { message: password, nonce: salt, parallelism: p.parallelism, tagLength: 32, memory: p.memoryKiB, passes: p.passes },
      (e, key) => (e ? reject(e) : resolve(key)),
    ),
  );
}

const sha256Hex = (s: string) => createHash("sha256").update(s).digest("hex");

/** NFKC first, so the same password typed on another keyboard still matches (NIST asks for it). */
const normalize = (s: string) => s.normalize("NFKC");

export async function toStored(scheme: Storage, password: string): Promise<string> {
  const p = normalize(password);
  if (scheme === "plain") return p;
  if (scheme === "sha256") return sha256Hex(p);
  const salt = randomBytes(16);
  return pw.encodeArgon2id(PARAMS, salt, await argon2id(p, salt));
}

async function matches(scheme: Storage, secret: string, password: string): Promise<boolean> {
  const p = normalize(password);
  if (scheme === "argon2id") {
    const parsed = pw.parseStoredSecret("argon2id", secret);
    const got = await argon2id(p, parsed.salt!, parsed.params);
    return got.length === parsed.hash!.length && timingSafeEqual(got, parsed.hash!);
  }
  const a = Buffer.from(scheme === "sha256" ? sha256Hex(p) : p);
  const b = Buffer.from(secret);
  return a.length === b.length && timingSafeEqual(a, b);
}

/** A real Argon2id hash no password matches: an unknown username costs as much as a wrong password. */
let dummy: Promise<string> | undefined;
const dummySecret = () => (dummy ??= toStored("argon2id", randomBytes(24).toString("base64")));

/**
 * Breach check, k-anonymity style: the lab's own leak list first, then the
 * Pwned Passwords range API when one is configured. A service that doesn't
 * answer fails open: the password is accepted, and the check says so.
 */
async function breachCheck(password: string): Promise<{ result: pw.BreachResult; prefix: string; suffix: string; lines?: number; remote: boolean }> {
  const { prefix, suffix } = await pw.rangeQuery(normalize(password));
  const local = await pw.localRange(prefix);
  const localCount = pw.countInRange(local, suffix);
  if (localCount > 0 || !config.pwnedPasswordsUrl) {
    return { result: { count: localCount, source: "the lab's leak list", checked: true }, prefix, suffix, lines: local ? local.split("\n").length : 0, remote: false };
  }
  try {
    const r = await fetch(`${config.pwnedPasswordsUrl}/range/${prefix}`, {
      headers: { "Add-Padding": "true", "User-Agent": "authscope-lab" },
      signal: AbortSignal.timeout(3000),
    });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const body = await r.text();
    return { result: { count: pw.countInRange(body, suffix), source: "Pwned Passwords", checked: true }, prefix, suffix, lines: body.split("\n").length, remote: true };
  } catch {
    return { result: { count: 0, source: "Pwned Passwords", checked: false }, prefix, suffix, remote: true };
  }
}

const masked = (password: string) => `${"•".repeat(Math.min(pw.passwordLength(password), 12))} (${pw.passwordLength(password)} characters)`;
const statusOf = (checks: Check[]) => (checks.some((c) => c.status === "fail") ? "fail" : checks.some((c) => c.status === "warn") ? "warn" : "pass");

function validate(username: unknown, password: unknown): asserts username is string {
  if (typeof username !== "string" || !USERNAME.test(username)) throw new FlowError(400, "Username: 1 to 32 letters, digits, dots, dashes or underscores.");
  if (typeof password !== "string" || password.length === 0) throw new FlowError(400, "Type a password.");
  if (password.length > MAX_PASSWORD_LENGTH) throw new FlowError(400, `Passwords up to ${MAX_PASSWORD_LENGTH} characters.`);
}

// ---------- Create an account ----------

export interface RegisterInput {
  runId: string;
  username: string;
  password: string;
  storage: Storage;
  enforcePolicy: boolean;
  throttled: boolean;
}

export function registerPassword(i: RegisterInput) {
  return step("password.register", { "authscope.run": i.runId, "authscope.storage": i.storage }, async () => {
    validate(i.username, i.password);
    emit({
      runId: i.runId,
      from: "browser",
      to: "app",
      kind: "request",
      label: "POST /api/password/register",
      payload: {
        username: i.username,
        password: masked(i.password),
        serverSettings: { storage: STORAGE_LABEL[i.storage], policy: i.enforcePolicy ? "on" : "off", throttling: i.throttled ? "on" : "off" },
        note: "TLS protects it on the way, but the app receives the password itself. That's why it must never keep it.",
      },
    });

    const checks = pw.checkPasswordPolicy(i.password, { username: i.username });
    const policyFailure = checks.find((c) => c.status === "fail");
    emit({
      runId: i.runId,
      from: "app",
      to: "app",
      kind: "note",
      label: "Checks the password against the policy",
      status: policyFailure ? (i.enforcePolicy ? "fail" : "warn") : "pass",
      checks,
      payload: policyFailure && !i.enforcePolicy ? { policy: "off: accepted anyway, so the attacks have something to find" } : undefined,
    });

    const breach = await breachCheck(i.password);
    const breachCheckResult = pw.checkBreach(breach.result);
    emit({
      runId: i.runId,
      from: "app",
      to: "app",
      kind: "note",
      label: breach.remote ? "Checks Pwned Passwords, sending only 5 characters of a hash" : "Checks known breaches, k-anonymity style",
      status: breachCheckResult.status === "fail" ? (i.enforcePolicy ? "fail" : "warn") : breachCheckResult.status === "warn" ? "warn" : "pass",
      checks: [breachCheckResult],
      payload: {
        sha1: `${breach.prefix}${breach.suffix.slice(0, 6)}… (computed in the app)`,
        sent: breach.remote
          ? `GET /range/${breach.prefix}: the first 5 hex characters, nothing else`
          : `nothing: the lab answers GET /range/${breach.prefix} from its own leak list (set pwnedPasswordsUrl to ask the real service)`,
        answer:
          breach.lines === undefined
            ? "no answer"
            : `${breach.lines} hash ${breach.lines === 1 ? "suffix" : "suffixes"} starting with ${breach.prefix}; the app looks for its own among them`,
        source: breach.result.source,
        why: "k-anonymity: hundreds of passwords share any 5-character prefix, so the service can't tell which one you have.",
      },
    });

    const refused = policyFailure ?? (breachCheckResult.status === "fail" ? breachCheckResult : undefined);
    if (refused && i.enforcePolicy) {
      emit({ runId: i.runId, from: "app", to: "browser", kind: "response", label: "422: password refused", status: "fail", payload: { reason: refused.detail } });
      throw new FlowError(422, `Password refused (${refused.ruleId}): ${refused.detail}.`);
    }

    const started = performance.now();
    const secret = await toStored(i.storage, i.password);
    const ms = performance.now() - started;
    if (!(await createPasswordAccount({ runId: i.runId, username: i.username, storage: i.storage, secret, throttled: i.throttled }))) {
      emit({
        runId: i.runId,
        from: "app",
        to: "browser",
        kind: "response",
        label: "409: that username is taken",
        status: "warn",
        checks: [
          {
            id: "enumeration",
            label: "Sign-up doesn't reveal which accounts exist",
            status: "warn",
            detail: "\"taken\" tells anyone the account exists. Rate-limit sign-up, or accept every request and confirm by email instead.",
            ruleId: "PW-05",
          },
        ],
      });
      throw new FlowError(409, "That username is taken in this run. Sign in, or pick another name.");
    }

    const storageCheck = pw.checkStorage(pw.parseStoredSecret(i.storage, secret));
    emit({
      runId: i.runId,
      from: "app",
      to: "database",
      kind: "request",
      label: "INSERT INTO password_accounts",
      status: storageCheck.status === "pass" ? "pass" : storageCheck.status === "warn" ? "warn" : "fail",
      checks: [storageCheck],
      payload: {
        username: i.username,
        storage: STORAGE_LABEL[i.storage],
        stored: secret,
        cost: i.storage === "argon2id" ? `${ms.toFixed(0)} ms and 19 MiB to compute, on purpose: every guess costs an attacker the same` : `${ms < 1 ? "under 1" : ms.toFixed(1)} ms`,
      },
    });
    emit({ runId: i.runId, from: "app", to: "browser", kind: "response", label: "201: account created", status: "pass" });
    return { username: i.username, storage: i.storage };
  });
}

// ---------- Sign in ----------

type Attempt =
  | { result: "ok"; account: PasswordAccount; ms: number }
  | { result: "wrong"; account: PasswordAccount; ms: number; failedCount: number; waitSeconds: number }
  | { result: "unknown"; ms: number }
  | { result: "throttled"; account: PasswordAccount; retryAfter: number };

/**
 * One sign-in attempt, the same for a user and for the attacker's scripts.
 * leaky: the server skips the dummy hash for unknown names, the shortcut that
 * makes response times give accounts away.
 */
async function attempt(runId: string, username: string, password: string, opts: { leaky?: boolean } = {}): Promise<Attempt> {
  const account = await passwordAccount(runId, username);
  // A throttled account is refused before the password is even checked, or
  // the attacker would still learn whether each guess was right.
  if (account?.throttled && account.lockedUntil && account.lockedUntil > Date.now()) {
    return { result: "throttled", account, retryAfter: Math.ceil((account.lockedUntil - Date.now()) / 1000) };
  }
  const started = performance.now();
  if (!account) {
    if (!opts.leaky) await matches("argon2id", await dummySecret(), password);
    return { result: "unknown", ms: performance.now() - started };
  }
  const ok = await matches(account.storage, account.secret, password);
  const ms = performance.now() - started;
  if (ok) {
    if (account.failedCount > 0) await resetPasswordFailures(runId, username);
    return { result: "ok", account, ms };
  }
  const f = await recordPasswordFailure(runId, username, (n) => (account.throttled ? pw.delayAfter(n) : 0));
  return { result: "wrong", account, ms, failedCount: f.failedCount, waitSeconds: f.lockedUntil ? Math.ceil((f.lockedUntil - Date.now()) / 1000) : 0 };
}

const SAME_ANSWER: Check = {
  id: "same-answer",
  label: "Same answer for an unknown user and a wrong password",
  status: "pass",
  detail: "both get 401 \"Wrong username or password\", and an unknown name still costs one Argon2id hash, so the timing tells nothing either",
};

const LEAKY_ANSWER: Check = {
  id: "same-answer",
  label: "Same answer for an unknown user and a wrong password",
  status: "fail",
  detail: "\"No account with that name\" and \"Wrong password\" tell anyone which accounts exist, and skipping the hash for unknown names makes them answer faster too",
  ruleId: "PW-05",
};

export function signInWithPassword(
  i: { runId: string; username: string; password: string; leaky?: boolean },
  startSession: (s: Omit<Session, "idHash" | "createdAt" | "expiresAt">) => Promise<Session>,
) {
  return step("password.login", { "authscope.run": i.runId, "authscope.attack": "none" }, async () => {
    validate(i.username, i.password);
    const startedAt = Date.now();
    emit({ runId: i.runId, from: "browser", to: "app", kind: "request", label: "POST /api/password/login", payload: { username: i.username, password: masked(i.password) } });
    const a = await attempt(i.runId, i.username, i.password, { leaky: i.leaky });

    if (a.result === "throttled") {
      markFailed("throttled");
      recordSignIn("password", "rejected");
      emit({
        runId: i.runId,
        from: "app",
        to: "browser",
        kind: "response",
        label: `429: too many wrong passwords, wait ${a.retryAfter}s`,
        status: "warn",
        checks: [pw.checkThrottling(true, 100)],
        payload: { "Retry-After": a.retryAfter, failedInARow: a.account.failedCount, note: "The password wasn't checked at all: a throttled account answers the same either way." },
      });
      throw new FlowError(429, `Too many wrong passwords for this account. Try again in ${a.retryAfter} s.`, { "Retry-After": String(a.retryAfter) });
    }

    if (a.result !== "ok") {
      markFailed("wrong username or password");
      recordSignIn("password", "rejected");
      emit({
        runId: i.runId,
        from: "app",
        to: "database",
        kind: "request",
        label: "Compares the password with the stored one",
        status: "fail",
        checks: [
          { id: "match", label: "Password matches", status: "fail", detail: a.result === "unknown" ? (i.leaky ? "no such account (answered at once)" : "no such account (compared against a dummy hash)") : "wrong password" },
          i.leaky ? LEAKY_ANSWER : SAME_ANSWER,
        ],
        payload:
          a.result === "wrong"
            ? { serverSideOnly: { failedInARow: a.failedCount, nextTryAllowedIn: a.account.throttled ? `${a.waitSeconds}s` : "now (throttling is off)" } }
            : undefined,
      });
      if (i.leaky) {
        const unknown = a.result === "unknown";
        emit({ runId: i.runId, from: "app", to: "browser", kind: "response", label: unknown ? "404: no account with that name" : "401: wrong password", status: "fail" });
        throw new FlowError(unknown ? 404 : 401, unknown ? "No account with that username." : "Wrong password.");
      }
      emit({ runId: i.runId, from: "app", to: "browser", kind: "response", label: "401: wrong username or password", status: "fail" });
      throw new FlowError(401, "Wrong username or password.");
    }

    emit({
      runId: i.runId,
      from: "app",
      to: "database",
      kind: "request",
      label: "Compares the password with the stored one",
      status: "pass",
      checks: [{ id: "match", label: "Password matches", status: "pass", detail: `${STORAGE_LABEL[a.account.storage]}, ${a.ms.toFixed(0)} ms` }],
    });
    const second = await startSecondFactor(i.runId, a.account.username);
    if (second) {
      const asks = second.factors.map((f) => (f === "totp" ? "a code from the authenticator app" : "a texted code")).join(", or ");
      emit({
        runId: i.runId,
        from: "app",
        to: "browser",
        kind: "response",
        label: `200: password right; now ${asks}`,
        status: "pass",
        payload: {
          "Set-Cookie": `${config.session.mfaCookie} (HttpOnly; ${config.session.mfaSeconds / 60} minutes): proves the password step, and nothing more`,
          session: "none yet: a password alone isn't enough for this account",
          accepts: second.factors,
        },
      });
      return { mfaRequired: true as const, user: a.account.username, factors: second.factors, ticket: second.ticket };
    }
    const session = await startSession({ method: "password", subject: a.account.username, verifiedPerson: false, account: accountKey(i.runId, a.account.username) });
    recordSignIn("password", "success", (Date.now() - startedAt) / 1000);
    emit({ runId: i.runId, from: "app", to: "browser", kind: "response", label: `Signed in as ${a.account.username} (Set-Cookie: session)`, status: "pass", payload: describeSession(session) });
    return { user: a.account.username };
  });
}

// ---------- Attacks ----------

/** The attacker's wordlist: common passwords, most common first, each also Capitalized. */
function wordlist(): string[] {
  const out = new Set<string>();
  for (const p of pw.COMMON_PASSWORDS) {
    out.add(p);
    out.add(p.charAt(0).toUpperCase() + p.slice(1));
  }
  return [...out];
}

async function targetAccount(runId: string, username: unknown): Promise<PasswordAccount> {
  if (typeof username !== "string" || !USERNAME.test(username)) throw new FlowError(400, "Name the account to attack.");
  const account = await passwordAccount(runId, username);
  if (!account) throw new FlowError(404, "No account by that name in this run: create one first.");
  return account;
}

/** Guesses per second for SHA-256 on this server, measured. */
function sha256Rate(): number {
  const n = 50_000;
  const started = performance.now();
  for (let k = 0; k < n; k++) createHash("sha256").update(`guess-${k}`).digest();
  return n / ((performance.now() - started) / 1000);
}

/** Order of magnitude for one current GPU on unsalted SHA-256 (hashcat-style benchmarks). */
const GPU_SHA256_PER_SECOND = 1e10;
const EXAMPLES = [
  { label: "8 characters, lower-case letters and digits", log10: 8 * Math.log10(36) },
  { label: "15 lower-case letters", log10: 15 * Math.log10(26) },
];

/** The table leaks; the attacker cracks the stored value offline, where no throttling applies. */
export function leakAndCrack(runId: string, username: unknown) {
  return step("password.attack.leak", { "authscope.run": runId, "authscope.attack": "leak" }, async () => {
    const victim = await targetAccount(runId, username);
    const rows = await passwordAccountsInRun(runId);
    const shared = rows.filter((r) => r.storage === victim.storage && r.secret === victim.secret).length;
    emit({
      runId,
      from: "attacker",
      to: "database",
      kind: "attack",
      label: "Copies the password table (SQL injection, a stolen backup)",
      status: "warn",
      payload: { rows: rows.map((r) => ({ username: r.username, storage: r.storage, stored: r.secret })) },
    });

    const parsed = pw.parseStoredSecret(victim.storage, victim.secret);
    const checks = [pw.checkStorage(parsed)];
    if (victim.storage !== "argon2id" && shared > 1) {
      checks.push({ id: "shared-hash", label: "Equal passwords look different", status: "fail", detail: `${shared} accounts store the same value: crack one, and you have them all`, ruleId: "PW-02" });
    }
    emit({ runId, from: "attacker", to: "attacker", kind: "note", label: `What the table gives away for ${victim.username}`, status: statusOf(checks), checks });

    if (victim.storage === "plain") {
      recordSignIn("password", "success", undefined, "leak");
      emit({ runId, from: "attacker", to: "attacker", kind: "attack", label: "Nothing to crack: the column is the password", status: "fail", payload: { password: victim.secret, next: "tries it on email, banking and work accounts: people reuse passwords" } });
      return { cracked: true, guesses: 0 };
    }

    const words = wordlist();
    // Argon2id gets time for the whole list on a typical core; slower hardware gives up and extrapolates.
    const budgetMs = victim.storage === "argon2id" ? 12_000 : 2000;
    const started = performance.now();
    let found: string | undefined;
    let tried = 0;
    for (const w of words) {
      if (performance.now() - started > budgetMs) break;
      tried++;
      const hit =
        victim.storage === "sha256"
          ? sha256Hex(normalize(w)) === victim.secret
          : (await argon2id(normalize(w), parsed.salt!, parsed.params)).equals(Buffer.from(parsed.hash!));
      if (hit) {
        found = w;
        break;
      }
    }
    const elapsed = (performance.now() - started) / 1000;
    const rate = victim.storage === "sha256" ? sha256Rate() : tried / Math.max(elapsed, 0.001);
    const perSecond = `${Math.round(rate).toLocaleString("en-US")} guesses a second on this server`;
    recordSignIn("password", found ? "success" : "failure", undefined, "leak");

    if (found) {
      emit({
        runId,
        from: "attacker",
        to: "attacker",
        kind: "attack",
        label: `Cracked after ${tried} guesses in ${pw.formatLongDuration(elapsed)}: "${found}"`,
        status: "fail",
        checks: [{ id: "wordlist", label: "Password isn't on a common-password list", status: "fail", detail: "the policy would have refused it", ruleId: "PW-03" }],
        payload: {
          rate: perSecond,
          lesson:
            victim.storage === "argon2id"
              ? "Even Argon2id falls to a common password: a slow hash buys time per guess, and the list was short. The policy is what stops this."
              : "A fast hash makes the wordlist almost free: the whole list took milliseconds.",
        },
      });
      return { cracked: true, guesses: tried, password: found };
    }

    const finished = tried === words.length;
    emit({
      runId,
      from: "attacker",
      to: "attacker",
      kind: "attack",
      label: finished ? `Not in the wordlist: ${tried} guesses in ${pw.formatLongDuration(elapsed)}` : `Gave up after ${tried} of ${words.length} guesses in ${pw.formatLongDuration(elapsed)}`,
      status: victim.storage === "argon2id" ? "pass" : "warn",
      payload: {
        rate: perSecond,
        wholeList: finished ? undefined : `about ${pw.formatLongDuration(words.length / rate)} for all ${words.length}`,
        bruteForceNext: Object.fromEntries(
          EXAMPLES.map((e) => [
            `a random ${e.label}`,
            victim.storage === "sha256"
              ? `${pw.crackTime(e.log10, GPU_SHA256_PER_SECOND)} on one GPU (about 10 billion SHA-256 guesses a second)`
              : `${pw.crackTime(e.log10, rate)} at this server's rate; GPUs gain little, since every guess needs 19 MiB of its own`,
          ]),
        ),
        note: "People don't pick at random: real crackers add rules (capitals, digits, years, leetspeak) and find human-chosen passwords far sooner.",
      },
    });
    return { cracked: false, guesses: tried };
  });
}

/** The attacker scripts sign-in attempts with common passwords against one account. */
export function guessOnline(runId: string, username: unknown) {
  return step("password.attack.guess", { "authscope.run": runId, "authscope.attack": "online-guessing" }, async () => {
    const victim = await targetAccount(runId, username);
    const words = wordlist();
    emit({
      runId,
      from: "attacker",
      to: "app",
      kind: "attack",
      label: `Scripts sign-ins as ${victim.username} with ${words.length} common passwords`,
      status: "warn",
      payload: { order: "most common first", note: "A botnet spreads these over thousands of IP addresses, so limits per IP address barely slow it; the limit has to be per account." },
    });

    const started = performance.now();
    let last: Attempt | undefined;
    let guesses = 0;
    for (const w of words) {
      last = await attempt(runId, victim.username, w);
      if (last.result === "throttled") break;
      guesses++;
      recordSignIn("password", last.result === "ok" ? "success" : "failure", undefined, "online-guessing");
      if (guesses <= 3 && last.result !== "ok") {
        emit({ runId, from: "attacker", to: "app", kind: "attack", label: `Guess ${guesses}: "${w}"`, status: "info" });
        emit({ runId, from: "app", to: "attacker", kind: "response", label: "401: wrong username or password", status: "pass" });
      }
      if (last.result === "ok") break;
    }
    const elapsed = (performance.now() - started) / 1000;
    const throttle = pw.checkThrottling(victim.throttled, words.length);

    if (last?.result === "ok" && (await hasSecondFactor(runId, victim.username))) {
      emit({
        runId,
        from: "app",
        to: "attacker",
        kind: "response",
        label: `Guess ${guesses}, "${words[guesses - 1]}", is the password, but a code is due`,
        status: "warn",
        checks: [throttle, SECOND_FACTOR, { id: "wordlist", label: "Password isn't on a common-password list", status: "fail", detail: "the policy would have refused it", ruleId: "PW-03" }],
        payload: { next: "The attacker now has the password and needs the code: try the authenticator attacks." },
      });
      return { takenOver: false, guesses, passwordFound: true };
    }

    if (last?.result === "ok") {
      emit({
        runId,
        from: "app",
        to: "attacker",
        kind: "response",
        label: `200: account taken over on guess ${guesses}, "${words[guesses - 1]}"`,
        status: "fail",
        checks: [throttle, { id: "wordlist", label: "Password isn't on a common-password list", status: "fail", detail: "the policy would have refused it", ruleId: "PW-03" }],
        payload: {
          elapsed: pw.formatLongDuration(elapsed),
          lesson: victim.throttled
            ? "Throttling only slows guessing down: a password near the top of the list falls in the free tries. The policy is what stops this."
            : "With no throttling, the server answered every guess as fast as it could.",
        },
      });
      return { takenOver: true, guesses };
    }

    if (last?.result === "throttled") {
      const waits = Array.from({ length: 8 }, (_, k) => pw.delayAfter(pw.DEFAULT_THROTTLE.freeAttempts + k));
      emit({
        runId,
        from: "app",
        to: "attacker",
        kind: "response",
        label: `429 after ${guesses} guesses: wait ${last.retryAfter}s, and every miss doubles it`,
        status: "pass",
        checks: [throttle],
        payload: {
          nextWaits: waits.map((s) => `${s}s`).join(", ") + " …",
          wholeList: `${pw.formatLongDuration(pw.secondsToGuess(words.length))} for all ${words.length} guesses, instead of ${pw.formatLongDuration(elapsed * (words.length / Math.max(guesses, 1)))}`,
          sideEffect: "The real user faces the same wait if they sign in now. Waits that start short and grow, rather than a lockout, keep an attacker from shutting them out for long.",
        },
      });
      return { takenOver: false, guesses, throttled: true };
    }

    emit({
      runId,
      from: "app",
      to: "attacker",
      kind: "response",
      label: `None of ${guesses} guesses worked, but nothing stopped them`,
      status: "warn",
      checks: [throttle],
      payload: { elapsed: pw.formatLongDuration(elapsed), note: "A longer list, or one built from this user's other leaked passwords, gets as many tries as it likes." },
    });
    return { takenOver: false, guesses };
  });
}

// ---------- Attacks across the directory ----------

/**
 * Colleagues the lab adds to a run for the attacks that need many accounts.
 * Created before the policy existed: two reused a password from the mock
 * leak, two picked the seasonal kind spraying tries, the rest are random.
 */
const COLLEAGUES: readonly { username: string; password?: string }[] = [
  { username: "frank", password: pw.MOCK_BREACH.find((b) => b.username === "frank")!.password },
  { username: "grace", password: pw.MOCK_BREACH.find((b) => b.username === "grace")!.password },
  { username: "heidi", password: "Winter2026!" },
  { username: "ivan", password: "Welcome2026!" },
  ...["judy", "mallory", "niaj", "olivia", "peggy", "rupert", "sybil", "trent"].map((username) => ({ username })),
];

/** Of the accounts whose password the attacker has, those an authenticator still protects. */
async function stoppedBySecondFactor(runId: string, usernames: string[]): Promise<string[]> {
  const out: string[] = [];
  for (const u of usernames) if (await hasSecondFactor(runId, u)) out.push(u);
  return out;
}

export async function ensureDirectory(runId: string): Promise<string[]> {
  const existing = new Set((await passwordAccountsInRun(runId, 200)).map((a) => a.username.toLowerCase()));
  const added: string[] = [];
  for (const c of COLLEAGUES) {
    if (existing.has(c.username)) continue;
    const password = c.password ?? `${randomBytes(18).toString("base64url")} colleague`;
    await createPasswordAccount({ runId, username: c.username, storage: "argon2id", secret: await toStored("argon2id", password), throttled: true });
    added.push(c.username);
  }
  if (added.length > 0) {
    emit({
      runId,
      from: "app",
      to: "database",
      kind: "note",
      label: `Adds ${added.length} colleagues to this run's directory`,
      status: "info",
      payload: {
        colleagues: added,
        storage: "Argon2id, throttled, like a well-run app",
        but: "Their accounts predate the password policy: some passwords are weak or reused. Which ones is what the attacks find out.",
      },
    });
  }
  return added;
}

const DEFENSES = {
  stuffing: [
    "Refuse breached passwords at sign-up and at every password change (the breach check above)",
    "Limit and challenge by source across accounts, not only per account",
    "MFA, or better, passkeys: a passkey is different for every site, so a leak elsewhere can't be replayed here",
  ],
  spraying: [
    "The policy and breach check refuse seasonal passwords; check old ones at the next sign-in and ask for a change",
    "Watch failures across accounts (one source, many accounts, the same few passwords) and challenge or block it",
    "MFA, or passkeys, so a guessed password alone gets nothing",
  ],
};

/** Replays another site's leak, one try per account: works wherever a password was reused. */
export function credentialStuffing(runId: string) {
  return step("password.attack.stuffing", { "authscope.run": runId, "authscope.attack": "credential-stuffing" }, async () => {
    await ensureDirectory(runId);
    const pairs = pw.MOCK_BREACH;
    emit({
      runId,
      from: "attacker",
      to: "app",
      kind: "attack",
      label: `Replays ${pairs.length} username and password pairs from another site's leak`,
      status: "warn",
      payload: {
        source: "a made-up site's breach, bought on a forum",
        pairs: pairs.map((b) => `${b.username} / ${b.password}`),
        note: "One try per account, from many IP addresses: neither per-account nor per-address limits fire.",
      },
    });

    const attempts: { account: string; ok: boolean }[] = [];
    const takenOver: string[] = [];
    let unknown = 0;
    for (const b of pairs) {
      const a = await attempt(runId, b.username, b.password);
      if (a.result === "unknown") {
        unknown++;
        continue;
      }
      const ok = a.result === "ok";
      attempts.push({ account: b.username, ok });
      recordSignIn("password", ok ? "success" : "failure", undefined, "credential-stuffing");
      if (ok) takenOver.push(a.account.username);
    }

    const stopped = await stoppedBySecondFactor(runId, takenOver);
    takenOver.splice(0, takenOver.length, ...takenOver.filter((n) => !stopped.includes(n)));
    const checks: Check[] = [
      pw.checkSprayDetection(attempts)[0]!,
      ...takenOver.map((name): Check => ({ id: `reuse-${name}`, label: `${name} doesn't reuse a leaked password`, status: "fail", detail: "the password from the other site's leak works here", ruleId: "PW-06" })),
      ...stopped.map((name): Check => ({ ...SECOND_FACTOR, id: `mfa-${name}`, detail: `${name} reused a leaked password, but has an authenticator: stopped at the code step` })),
    ];
    emit({
      runId,
      from: "app",
      to: "attacker",
      kind: "response",
      label: takenOver.length
        ? `${takenOver.length} of ${pairs.length} pairs worked: ${takenOver.join(", ")}`
        : stopped.length
          ? `${stopped.length} leaked passwords worked, but the code step stopped them`
          : `None of the ${pairs.length} pairs worked`,
      status: takenOver.length ? "fail" : stopped.length ? "warn" : "pass",
      checks,
      payload: { takenOver, passwordKnownButCodeDue: stopped.length ? stopped : undefined, noSuchAccount: unknown, defenses: DEFENSES.stuffing },
    });
    return { takenOver, stopped, tried: pairs.length };
  });
}

/** A few seasonal passwords against every account: stays under per-account limits. */
export function passwordSpray(runId: string) {
  return step("password.attack.spraying", { "authscope.run": runId, "authscope.attack": "password-spraying" }, async () => {
    await ensureDirectory(runId);
    const accounts = (await passwordAccountsInRun(runId, 200)).map((a) => a.username);
    emit({
      runId,
      from: "attacker",
      to: "app",
      kind: "attack",
      label: `Tries ${pw.SPRAY_PASSWORDS.length} seasonal passwords against all ${accounts.length} accounts`,
      status: "warn",
      payload: { passwords: pw.SPRAY_PASSWORDS, accounts, note: "Wide and slow: a few tries per account, spread over time and addresses." },
    });

    const attempts: { account: string; ok: boolean }[] = [];
    const takenOver: { account: string; password: string }[] = [];
    for (const password of pw.SPRAY_PASSWORDS) {
      for (const account of accounts) {
        if (takenOver.some((t) => t.account === account)) continue;
        const a = await attempt(runId, account, password);
        if (a.result === "unknown" || a.result === "throttled") continue;
        const ok = a.result === "ok";
        attempts.push({ account, ok });
        recordSignIn("password", ok ? "success" : "failure", undefined, "password-spraying");
        if (ok) takenOver.push({ account, password });
      }
    }

    const stopped = await stoppedBySecondFactor(runId, takenOver.map((t) => t.account));
    takenOver.splice(0, takenOver.length, ...takenOver.filter((t) => !stopped.includes(t.account)));
    const checks: Check[] = [
      ...pw.checkSprayDetection(attempts),
      ...stopped.map((name): Check => ({ ...SECOND_FACTOR, id: `mfa-${name}`, detail: `${name}'s password was guessed, but the authenticator stopped the attacker at the code step` })),
      ...takenOver.map((t): Check => ({ id: `weak-${t.account}`, label: `${t.account}'s password passes today's policy`, status: "fail", detail: `"${t.password}": short, and on every spraying list`, ruleId: "PW-03" })),
    ];
    emit({
      runId,
      from: "app",
      to: "attacker",
      kind: "response",
      label: takenOver.length
        ? `${takenOver.length} accounts fell: ${takenOver.map((t) => t.account).join(", ")}`
        : stopped.length
          ? `${stopped.length} passwords guessed, but the code step stopped them`
          : "No account fell",
      status: takenOver.length ? "fail" : stopped.length ? "warn" : "pass",
      checks,
      payload: { tries: attempts.length, takenOver, passwordKnownButCodeDue: stopped.length ? stopped : undefined, defenses: DEFENSES.spraying },
    });
    return { takenOver: takenOver.map((t) => t.account), stopped, tries: attempts.length };
  });
}

/** Usernames attackers try first. */
export const PROBES = ["admin", "root", "support", "test", "alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "oscar", "zoe"];

export const median = (xs: number[]) => {
  if (xs.length === 0) return 0;
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)]!;
};

/** Probes likely usernames with a wrong password: the answers, and their timing, say which exist. */
export function enumerateUsers(runId: string, leaky: boolean) {
  return step("password.attack.enumeration", { "authscope.run": runId, "authscope.attack": "enumeration" }, async () => {
    await ensureDirectory(runId);
    emit({
      runId,
      from: "attacker",
      to: "app",
      kind: "attack",
      label: `Probes ${PROBES.length} likely usernames with a wrong password`,
      status: "warn",
      payload: { probes: PROBES, server: leaky ? "leaky: says which part was wrong" : "one answer for both cases" },
    });

    const results: { name: string; exists: boolean; answer: string; ms: number }[] = [];
    for (const name of PROBES) {
      const started = performance.now();
      const a = await attempt(runId, name, `wrong ${randomBytes(6).toString("hex")}`, { leaky });
      const ms = performance.now() - started;
      const exists = a.result !== "unknown";
      if (exists) recordSignIn("password", "failure", undefined, "enumeration");
      const answer =
        a.result === "throttled" ? "429 Too many attempts" : leaky ? (exists ? "401 Wrong password" : "404 No account with that username") : "401 Wrong username or password";
      results.push({ name, exists, answer, ms });
    }

    const byAnswer = results.filter((r) => r.answer !== "401 Wrong username or password" && r.answer !== "404 No account with that username").map((r) => r.name);
    const unknownMs = median(results.filter((r) => !r.exists).map((r) => r.ms));
    const realMs = median(results.filter((r) => r.exists).map((r) => r.ms));
    // A gap bigger than jitter: 5 ms, or a quarter of the slower path.
    const timingLeaks = Math.abs(realMs - unknownMs) > Math.max(5, 0.25 * Math.max(realMs, unknownMs));
    const checks: Check[] = [
      leaky ? LEAKY_ANSWER : { ...SAME_ANSWER, status: byAnswer.length ? "warn" : "pass", detail: byAnswer.length ? "same message, but only a real account can be throttled: a 429 gives it away" : SAME_ANSWER.detail },
      {
        id: "timing",
        label: "Response time doesn't depend on the account",
        status: timingLeaks ? "fail" : "pass",
        detail: `unknown names answered in ${unknownMs.toFixed(0)} ms, real ones in ${realMs.toFixed(0)} ms${timingLeaks ? ": a stopwatch tells them apart" : ""}`,
        ruleId: timingLeaks ? "PW-05" : undefined,
      },
    ];
    const found = [...new Set([...byAnswer, ...(timingLeaks ? results.filter((r) => r.exists).map((r) => r.name) : [])])];
    emit({
      runId,
      from: "app",
      to: "attacker",
      kind: "response",
      label: found.length ? `The attacker learns ${found.length} real accounts: ${found.join(", ")}` : "The answers give nothing away",
      status: found.length ? "fail" : "pass",
      checks,
      payload: {
        answers: Object.fromEntries(results.map((r) => [r.name, `${r.answer}, ${r.ms.toFixed(0)} ms`])),
        why: "A list of real accounts makes spraying and stuffing cheaper, and phishing more convincing.",
        stillOpen: "Sign-up can leak the same thing (\"that username is taken\"), and so can password reset.",
      },
    });
    return { found, leaky };
  });
}

export function parseStorage(v: unknown): Storage {
  return STORAGES.includes(v as Storage) ? (v as Storage) : "argon2id";
}
