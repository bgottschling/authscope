// The lab's state, kept in Postgres: users and their passkeys, sessions,
// pending challenges and OIDC requests. Every function awaits the schema
// (ready()), so callers never see a half-migrated database.
//
// The live event stream (events.ts) stays in memory: it's a view of what
// happened, and nothing depends on it after the page closes.

import { createHash } from "node:crypto";
import type { CredentialPublicKey } from "@authscope/engine/passkey";
import { ready, sql } from "./db";

export { sweep } from "./db";

export interface StoredCredential {
  id: string;
  publicKey: Uint8Array;
  publicKeyJwk: CredentialPublicKey;
  counter: number;
  transports?: string[];
  aaguid: string;
  authenticatorName?: string;
  backedUp: boolean;
  createdAt: number;
}

export interface User {
  id: string;
  name: string;
  credentials: StoredCredential[];
  /** A signed "verified person" claim from the mock verifier, bound to one passkey. */
  verifiedClaim?: string;
}

export interface Session {
  /** SHA-256 of the cookie value: the cookie itself is never stored. */
  idHash: string;
  userId?: string;
  method: "passkey" | "oidc" | "password" | "password+totp" | "password+sms" | "email-code" | "magic-link" | "saml";
  subject: string;
  /** The lab account (run_id/username_key) for password-family sessions. */
  account?: string;
  createdAt: number;
  expiresAt: number;
  /** When the user last passed a passkey check with user verification. */
  lastUserVerifiedAt?: number;
  credentialId?: string;
  verifiedPerson: boolean;
  idTokenClaims?: Record<string, unknown>;
}

export interface PendingChallenge {
  challenge: string;
  kind: "register" | "login" | "stepup";
  runId: string;
  userId?: string;
  sessionIdHash?: string;
  createdAt: number;
  expiresAt: number;
}

export interface PendingOidc {
  runId: string;
  state: string;
  nonce: string;
  codeVerifier: string;
  codeChallenge: string;
  /** "register" opened Keycloak's sign-up page (prompt=create). */
  intent: "signin" | "register";
  attack?: string;
  createdAt: number;
  expiresAt: number;
}

export function randomId(bytes = 16): string {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(bytes))).toString("base64url");
}

export function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("base64url");
}

// Row types as postgres.js returns them: timestamptz as Date, int8 as string.
type Row = Record<string, unknown>;
const ms = (d: unknown) => (d instanceof Date ? d.getTime() : undefined);
const json = <T>(v: unknown): T => (typeof v === "string" ? JSON.parse(v) : v) as T;
const opt = <T>(v: T | null | undefined): T | undefined => v ?? undefined;

function toCredential(r: Row): StoredCredential {
  return {
    id: r.id as string,
    publicKey: new Uint8Array(r.public_key as Uint8Array),
    publicKeyJwk: json<CredentialPublicKey>(r.public_key_jwk),
    counter: Number(r.counter),
    transports: (r.transports as string[] | null) ?? undefined,
    aaguid: r.aaguid as string,
    authenticatorName: opt(r.authenticator_name as string | null),
    backedUp: r.backed_up as boolean,
    createdAt: ms(r.created_at)!,
  };
}

function toSession(r: Row): Session {
  return {
    idHash: r.id_hash as string,
    userId: opt(r.user_id as string | null),
    method: r.method as Session["method"],
    subject: r.subject as string,
    createdAt: ms(r.created_at)!,
    expiresAt: ms(r.expires_at)!,
    lastUserVerifiedAt: ms(r.last_user_verified_at),
    credentialId: opt(r.credential_id as string | null),
    verifiedPerson: r.verified_person as boolean,
    idTokenClaims: r.id_token_claims ? json<Record<string, unknown>>(r.id_token_claims) : undefined,
    account: opt(r.account as string | null),
  };
}

function toChallenge(r: Row): PendingChallenge {
  return {
    challenge: r.challenge as string,
    kind: r.kind as PendingChallenge["kind"],
    runId: r.run_id as string,
    userId: opt(r.user_id as string | null),
    sessionIdHash: opt(r.session_id_hash as string | null),
    createdAt: ms(r.created_at)!,
    expiresAt: ms(r.expires_at)!,
  };
}

// ---------- Users and passkeys ----------

/** Finds the user by name (case-insensitive), creating them if new. */
export async function userByNameOrCreate(name: string): Promise<User> {
  await ready();
  const [u] = await sql`
    insert into users (id, name, name_key) values (${randomId(16)}, ${name}, ${name.toLowerCase()})
    on conflict (name_key) do update set name_key = excluded.name_key
    returning id, name, verified_claim`;
  return { id: u!.id, name: u!.name, verifiedClaim: opt(u!.verified_claim), credentials: await credentialsOf(u!.id) };
}

export async function userById(id: string): Promise<User | undefined> {
  await ready();
  const [u] = await sql`select id, name, verified_claim from users where id = ${id}`;
  if (!u) return undefined;
  return { id: u.id, name: u.name, verifiedClaim: opt(u.verified_claim), credentials: await credentialsOf(u.id) };
}

async function credentialsOf(userId: string): Promise<StoredCredential[]> {
  const rows = await sql`select * from credentials where user_id = ${userId} order by created_at`;
  return rows.map(toCredential);
}

/** The passkey with this ID and the user it belongs to. */
export async function findCredential(id: string): Promise<{ user: User; cred: StoredCredential } | undefined> {
  await ready();
  const [r] = await sql`select * from credentials where id = ${id}`;
  if (!r) return undefined;
  const user = await userById(r.user_id);
  return user && { user, cred: toCredential(r) };
}

export async function addCredential(userId: string, c: StoredCredential): Promise<void> {
  await ready();
  await sql`
    insert into credentials (id, user_id, public_key, public_key_jwk, counter, transports, aaguid, authenticator_name, backed_up)
    values (${c.id}, ${userId}, ${c.publicKey}, ${JSON.stringify(c.publicKeyJwk)}::jsonb, ${c.counter}, ${c.transports ?? []},
            ${c.aaguid}, ${c.authenticatorName ?? null}, ${c.backedUp})`;
}

export async function recordCredentialUse(id: string, counter: number): Promise<void> {
  await sql`update credentials set counter = ${counter}, last_used_at = now() where id = ${id}`;
}

export async function setVerifiedClaim(userId: string, token: string): Promise<void> {
  await ready();
  await sql`update users set verified_claim = ${token} where id = ${userId}`;
}

// ---------- Challenges ----------

export async function saveChallenge(c: Omit<PendingChallenge, "createdAt">): Promise<void> {
  await ready();
  await sql`
    insert into challenges (challenge, kind, run_id, user_id, session_id_hash, expires_at)
    values (${c.challenge}, ${c.kind}, ${c.runId}, ${c.userId ?? null}, ${c.sessionIdHash ?? null}, ${new Date(c.expiresAt)})`;
}

/** The newest unexpired challenge of this kind for the run. */
export async function latestPending(runId: string, kind: PendingChallenge["kind"]): Promise<PendingChallenge | undefined> {
  await ready();
  const [r] = await sql`
    select * from challenges
    where run_id = ${runId} and kind = ${kind} and expires_at > now()
    order by expires_at desc limit 1`;
  return r ? toChallenge(r) : undefined;
}

/**
 * Spends a challenge. Deleting and reading it in one statement makes it
 * single-use even under concurrent requests: only one caller gets `true`.
 */
export async function consumeChallenge(challenge: string): Promise<boolean> {
  return sql.begin(async (tx) => {
    const gone = await tx`delete from challenges where challenge = ${challenge} returning challenge`;
    await tx`insert into used_challenges (challenge) values (${challenge}) on conflict do nothing`;
    return gone.length === 1;
  });
}

export async function wasUsed(challenge: string): Promise<boolean> {
  await ready();
  const [r] = await sql`select 1 from used_challenges where challenge = ${challenge}`;
  return Boolean(r);
}

export async function saveLastRegistration(runId: string, response: unknown): Promise<void> {
  await sql`
    insert into last_registrations (run_id, response) values (${runId}, ${JSON.stringify(response)}::jsonb)
    on conflict (run_id) do update set response = excluded.response, created_at = now()`;
}

export async function lastRegistration<T>(runId: string): Promise<T | undefined> {
  await ready();
  const [r] = await sql`select response from last_registrations where run_id = ${runId}`;
  return r ? json<T>(r.response) : undefined;
}

// ---------- Sessions ----------

export async function insertSession(s: Session): Promise<void> {
  await ready();
  await sql`
    insert into sessions (id_hash, user_id, method, subject, credential_id, verified_person, last_user_verified_at, id_token_claims, account, created_at, expires_at)
    values (${s.idHash}, ${s.userId ?? null}, ${s.method}, ${s.subject}, ${s.credentialId ?? null}, ${s.verifiedPerson},
            ${s.lastUserVerifiedAt ? new Date(s.lastUserVerifiedAt) : null},
            ${s.idTokenClaims ? JSON.stringify(s.idTokenClaims) : null}::jsonb,
            ${s.account ?? null}, ${new Date(s.createdAt)}, ${new Date(s.expiresAt)})`;
}

export async function sessionByToken(token: string): Promise<Session | undefined> {
  await ready();
  const [r] = await sql`select * from sessions where id_hash = ${hashToken(token)} and expires_at > now()`;
  return r ? toSession(r) : undefined;
}

export async function deleteSessionByToken(token: string): Promise<void> {
  await ready();
  await sql`delete from sessions where id_hash = ${hashToken(token)}`;
}

export async function markUserVerified(idHash: string, at = Date.now()): Promise<void> {
  await sql`update sessions set last_user_verified_at = ${new Date(at)} where id_hash = ${idHash}`;
}

// ---------- OIDC requests ----------

export async function saveOidcRequest(p: Omit<PendingOidc, "createdAt">): Promise<void> {
  await ready();
  await sql`
    insert into oidc_requests (state, run_id, nonce, code_verifier, code_challenge, intent, attack, expires_at)
    values (${p.state}, ${p.runId}, ${p.nonce}, ${p.codeVerifier}, ${p.codeChallenge}, ${p.intent}, ${p.attack ?? null}, ${new Date(p.expiresAt)})`;
}

/** Reads and deletes the request in one step: a state works for one callback only. */
export async function takeOidcRequest(state: string): Promise<PendingOidc | undefined> {
  await ready();
  const [r] = await sql`delete from oidc_requests where state = ${state} and expires_at > now() returning *`;
  if (!r) return undefined;
  return {
    state: r.state,
    runId: r.run_id,
    nonce: r.nonce,
    codeVerifier: r.code_verifier,
    codeChallenge: r.code_challenge,
    intent: r.intent,
    attack: opt(r.attack),
    createdAt: ms(r.created_at)!,
    expiresAt: ms(r.expires_at)!,
  };
}

// ---------- Password accounts ----------

export interface PasswordAccount {
  runId: string;
  username: string;
  storage: "argon2id" | "sha256" | "plain";
  secret: string;
  throttled: boolean;
  failedCount: number;
  lockedUntil?: number;
  createdAt: number;
}

function toPasswordAccount(r: Row): PasswordAccount {
  return {
    runId: r.run_id as string,
    username: r.username as string,
    storage: r.storage as PasswordAccount["storage"],
    secret: r.secret as string,
    throttled: r.throttled as boolean,
    failedCount: r.failed_count as number,
    lockedUntil: ms(r.locked_until),
    createdAt: ms(r.created_at)!,
  };
}

const key = (username: string) => username.normalize("NFKC").toLowerCase();

/** The account a session belongs to: run ID and username key. */
export const accountKey = (runId: string, username: string) => `${runId}/${key(username)}`;

/** Creates the account; false if the run already has one by that name. */
export async function createPasswordAccount(a: Pick<PasswordAccount, "runId" | "username" | "storage" | "secret" | "throttled">): Promise<boolean> {
  await ready();
  const rows = await sql`
    insert into password_accounts (run_id, username_key, username, storage, secret, throttled)
    values (${a.runId}, ${key(a.username)}, ${a.username}, ${a.storage}, ${a.secret}, ${a.throttled})
    on conflict do nothing
    returning username`;
  return rows.length === 1;
}

export async function passwordAccount(runId: string, username: string): Promise<PasswordAccount | undefined> {
  await ready();
  const [r] = await sql`select * from password_accounts where run_id = ${runId} and username_key = ${key(username)}`;
  return r ? toPasswordAccount(r) : undefined;
}

/** Every account in the run, as a leaked table would show them. */
export async function passwordAccountsInRun(runId: string, limit = 20): Promise<PasswordAccount[]> {
  await ready();
  const rows = await sql`select * from password_accounts where run_id = ${runId} order by created_at limit ${limit}`;
  return rows.map(toPasswordAccount);
}

/**
 * Counts a failed guess and sets the wait that follows it, under a row lock so
 * concurrent guesses can't share one count. Returns the new count and wait.
 */
export async function recordPasswordFailure(runId: string, username: string, delayFor: (failures: number) => number): Promise<{ failedCount: number; lockedUntil?: number }> {
  return sql.begin(async (tx) => {
    const [r] = await tx`select failed_count from password_accounts where run_id = ${runId} and username_key = ${key(username)} for update`;
    if (!r) return { failedCount: 0 };
    const failedCount = (r.failed_count as number) + 1;
    const delay = delayFor(failedCount);
    const lockedUntil = delay > 0 ? new Date(Date.now() + delay * 1000) : null;
    await tx`update password_accounts set failed_count = ${failedCount}, locked_until = ${lockedUntil} where run_id = ${runId} and username_key = ${key(username)}`;
    return { failedCount, lockedUntil: lockedUntil?.getTime() };
  });
}

export async function resetPasswordFailures(runId: string, username: string): Promise<void> {
  await sql`update password_accounts set failed_count = 0, locked_until = null where run_id = ${runId} and username_key = ${key(username)}`;
}

// ---------- TOTP factors ----------

export interface TotpFactor {
  runId: string;
  usernameKey: string;
  /** Base32, or v1.<iv>.<ciphertext> when encrypted. */
  secret: string;
  encrypted: boolean;
  window: number;
  throttle: "account" | "attempt" | "off";
  replayProtection: boolean;
  confirmedAt?: number;
  lastUsedStep?: number;
  failedCount: number;
  lockedUntil?: number;
}

function toTotpFactor(r: Row): TotpFactor {
  return {
    runId: r.run_id as string,
    usernameKey: r.username_key as string,
    secret: r.secret as string,
    encrypted: r.encrypted as boolean,
    window: r.window_steps as number,
    throttle: r.throttle as TotpFactor["throttle"],
    replayProtection: r.replay_protection as boolean,
    confirmedAt: ms(r.confirmed_at),
    lastUsedStep: r.last_used_step === null || r.last_used_step === undefined ? undefined : Number(r.last_used_step),
    failedCount: r.failed_count as number,
    lockedUntil: ms(r.locked_until),
  };
}

/**
 * Sets up a new secret, unconfirmed, replacing any earlier one and its
 * recovery codes: sign-in asks for codes only once one has been typed back.
 */
export async function saveTotpFactor(f: Pick<TotpFactor, "runId" | "secret" | "encrypted" | "window" | "throttle" | "replayProtection"> & { username: string }): Promise<void> {
  await ready();
  await sql`
    insert into totp_factors (run_id, username_key, secret, encrypted, window_steps, throttle, replay_protection)
    values (${f.runId}, ${key(f.username)}, ${f.secret}, ${f.encrypted}, ${f.window}, ${f.throttle}, ${f.replayProtection})
    on conflict (run_id, username_key) do update set
      secret = excluded.secret, encrypted = excluded.encrypted, window_steps = excluded.window_steps,
      throttle = excluded.throttle, replay_protection = excluded.replay_protection,
      confirmed_at = null, last_used_step = null, failed_count = 0, locked_until = null, created_at = now()`;
  await sql`delete from recovery_codes where run_id = ${f.runId} and username_key = ${key(f.username)}`;
}

export async function totpFactor(runId: string, username: string): Promise<TotpFactor | undefined> {
  await ready();
  const [r] = await sql`select * from totp_factors where run_id = ${runId} and username_key = ${key(username)}`;
  return r ? toTotpFactor(r) : undefined;
}

/** Every factor in the run with its account name, as a leaked table would show them. */
export async function totpFactorsInRun(runId: string): Promise<(TotpFactor & { username: string })[]> {
  await ready();
  const rows = await sql`
    select f.*, a.username from totp_factors f
    join password_accounts a using (run_id, username_key)
    where f.run_id = ${runId} order by f.created_at limit 50`;
  return rows.map((r) => ({ ...toTotpFactor(r), username: r.username as string }));
}

export async function confirmTotpFactor(runId: string, username: string, codeHashes: string[]): Promise<void> {
  await sql.begin(async (tx) => {
    await tx`update totp_factors set confirmed_at = now() where run_id = ${runId} and username_key = ${key(username)}`;
    for (const h of codeHashes) {
      await tx`insert into recovery_codes (run_id, username_key, code_hash) values (${runId}, ${key(username)}, ${h})`;
    }
  });
}

/**
 * Records an accepted code's time step. With replay protection, the update
 * only happens if the step is newer than the last one, in one statement: two
 * requests racing with the same code can't both win.
 */
export async function claimTotpStep(runId: string, username: string, step: number, replayProtection: boolean): Promise<boolean> {
  const rows = replayProtection
    ? await sql`
        update totp_factors set last_used_step = ${step}, failed_count = 0, locked_until = null
        where run_id = ${runId} and username_key = ${key(username)} and (last_used_step is null or last_used_step < ${step})
        returning 1`
    : await sql`
        update totp_factors set last_used_step = greatest(coalesce(last_used_step, ${step}), ${step}), failed_count = 0, locked_until = null
        where run_id = ${runId} and username_key = ${key(username)}
        returning 1`;
  return rows.length === 1;
}

/** Counts a wrong code against the account and sets the wait that follows it. */
export async function recordTotpFailure(runId: string, username: string, delayFor: (failures: number) => number): Promise<{ failedCount: number; lockedUntil?: number }> {
  return sql.begin(async (tx) => {
    const [r] = await tx`select failed_count from totp_factors where run_id = ${runId} and username_key = ${key(username)} for update`;
    if (!r) return { failedCount: 0 };
    const failedCount = (r.failed_count as number) + 1;
    const delay = delayFor(failedCount);
    const lockedUntil = delay > 0 ? new Date(Date.now() + delay * 1000) : null;
    await tx`update totp_factors set failed_count = ${failedCount}, locked_until = ${lockedUntil} where run_id = ${runId} and username_key = ${key(username)}`;
    return { failedCount, lockedUntil: lockedUntil?.getTime() };
  });
}

/** Spends a recovery code: true once per code. */
export async function useRecoveryCode(runId: string, username: string, codeHash: string): Promise<{ used: boolean; left: number }> {
  await ready();
  const rows = await sql`
    update recovery_codes set used_at = now()
    where run_id = ${runId} and username_key = ${key(username)} and code_hash = ${codeHash} and used_at is null
    returning 1`;
  const [c] = await sql`select count(*)::int as n from recovery_codes where run_id = ${runId} and username_key = ${key(username)} and used_at is null`;
  return { used: rows.length === 1, left: c!.n as number };
}

// ---------- The code step after a right password ----------

export interface MfaTicket {
  runId: string;
  username: string;
  failedCount: number;
  expiresAt: number;
}

export async function createMfaTicket(runId: string, username: string, ticketHash: string, expiresAt: number): Promise<void> {
  await ready();
  await sql`
    insert into mfa_tickets (ticket_hash, run_id, username_key, expires_at)
    values (${ticketHash}, ${runId}, ${key(username)}, ${new Date(expiresAt)})`;
}

export async function mfaTicket(ticketHash: string): Promise<MfaTicket | undefined> {
  await ready();
  const [r] = await sql`
    select t.*, a.username from mfa_tickets t
    join password_accounts a using (run_id, username_key)
    where t.ticket_hash = ${ticketHash} and t.expires_at > now()`;
  return r ? { runId: r.run_id, username: r.username, failedCount: r.failed_count, expiresAt: ms(r.expires_at)! } : undefined;
}

/** Counts a wrong code against this sign-in attempt only. */
export async function recordTicketFailure(ticketHash: string): Promise<number> {
  const [r] = await sql`update mfa_tickets set failed_count = failed_count + 1 where ticket_hash = ${ticketHash} returning failed_count`;
  return (r?.failed_count as number | undefined) ?? 0;
}

export async function deleteMfaTicket(ticketHash: string): Promise<void> {
  await sql`delete from mfa_tickets where ticket_hash = ${ticketHash}`;
}

// ---------- Codes and links sent by email ----------

export interface EmailToken {
  tokenHash: string;
  runId: string;
  username: string;
  purpose: "code" | "link" | "reset" | "sms";
  browserHash?: string;
  oneClick: boolean;
  singleUse: boolean;
  maxAttempts?: number;
  attempts: number;
  signOutAll: boolean;
  usedAt?: number;
  createdAt: number;
  expiresAt: number;
}

function toEmailToken(r: Row): EmailToken {
  return {
    tokenHash: r.token_hash as string,
    runId: r.run_id as string,
    username: r.username as string,
    purpose: r.purpose as EmailToken["purpose"],
    browserHash: opt(r.browser_hash as string | null),
    oneClick: r.one_click as boolean,
    singleUse: r.single_use as boolean,
    maxAttempts: opt(r.max_attempts as number | null),
    attempts: r.attempts as number,
    signOutAll: r.sign_out_all as boolean,
    usedAt: ms(r.used_at),
    createdAt: ms(r.created_at)!,
    expiresAt: ms(r.expires_at)!,
  };
}

export async function saveEmailToken(
  t: Pick<EmailToken, "tokenHash" | "runId" | "username" | "purpose" | "browserHash" | "oneClick" | "singleUse" | "maxAttempts" | "signOutAll" | "expiresAt">,
): Promise<void> {
  await ready();
  await sql`
    insert into email_tokens (token_hash, run_id, username_key, purpose, browser_hash, one_click, single_use, max_attempts, sign_out_all, expires_at)
    values (${t.tokenHash}, ${t.runId}, ${key(t.username)}, ${t.purpose}, ${t.browserHash ?? null}, ${t.oneClick}, ${t.singleUse},
            ${t.maxAttempts ?? null}, ${t.signOutAll}, ${new Date(t.expiresAt)})`;
}

/** The token by its hash, used or not (so a second use can be reported as such), with its account's name. */
export async function emailToken(tokenHash: string): Promise<EmailToken | undefined> {
  await ready();
  const [r] = await sql`
    select t.*, a.username from email_tokens t join password_accounts a using (run_id, username_key)
    where t.token_hash = ${tokenHash}`;
  return r ? toEmailToken(r) : undefined;
}

/** The account's newest code (emailed, or texted) that is still usable. */
export async function activeEmailCode(runId: string, username: string, purpose: "code" | "sms" = "code"): Promise<EmailToken | undefined> {
  await ready();
  const [r] = await sql`
    select t.*, a.username from email_tokens t join password_accounts a using (run_id, username_key)
    where t.run_id = ${runId} and t.username_key = ${key(username)} and t.purpose = ${purpose}
      and t.used_at is null and t.expires_at > now()
    order by t.created_at desc limit 1`;
  return r ? toEmailToken(r) : undefined;
}

export async function emailTokensSince(runId: string, username: string, purpose: EmailToken["purpose"], since: number): Promise<number> {
  const [r] = await sql`
    select count(*)::int as n from email_tokens
    where run_id = ${runId} and username_key = ${key(username)} and purpose = ${purpose} and created_at > ${new Date(since)}`;
  return r!.n as number;
}

/** Counts a wrong try against a code; at the limit, the code is spent. Returns the tries so far. */
export async function recordCodeAttempt(tokenHash: string): Promise<number> {
  const [r] = await sql`
    update email_tokens set attempts = attempts + 1,
      used_at = case when max_attempts is not null and attempts + 1 >= max_attempts then now() else used_at end
    where token_hash = ${tokenHash} returning attempts`;
  return (r?.attempts as number | undefined) ?? 0;
}

/**
 * Uses a token. Single-use tokens are marked in the same statement that checks
 * them, so two requests racing with one link can't both win.
 */
export async function spendEmailToken(tokenHash: string): Promise<boolean> {
  const rows = await sql`
    update email_tokens set used_at = coalesce(used_at, now())
    where token_hash = ${tokenHash} and expires_at > now() and (used_at is null or not single_use)
    returning 1`;
  return rows.length === 1;
}

/** Cancels the account's other tokens of this kind: a new reset link, or a finished reset, voids the old ones. */
export async function cancelEmailTokens(runId: string, username: string, purpose: EmailToken["purpose"], except?: string): Promise<number> {
  const rows = await sql`
    update email_tokens set used_at = now()
    where run_id = ${runId} and username_key = ${key(username)} and purpose = ${purpose} and used_at is null
      and single_use and token_hash <> ${except ?? ""}
    returning 1`;
  return rows.length;
}

/** A new password: the old one stops working, and so do the failure counts. */
export async function setPassword(runId: string, username: string, secret: string): Promise<void> {
  await sql`
    update password_accounts set secret = ${secret}, failed_count = 0, locked_until = null
    where run_id = ${runId} and username_key = ${key(username)}`;
}

/** Ends every session of this account except one; returns how many ended. */
export async function endAccountSessions(account: string, exceptIdHash?: string): Promise<number> {
  const rows = await sql`delete from sessions where account = ${account} and id_hash <> ${exceptIdHash ?? ""} returning 1`;
  return rows.length;
}

export async function countAccountSessions(account: string): Promise<number> {
  const [r] = await sql`select count(*)::int as n from sessions where account = ${account} and expires_at > now()`;
  return r!.n as number;
}

// ---------- Texted codes, over the simulated phone network ----------

export interface SmsFactor {
  runId: string;
  username: string;
  phone: string;
  simHolder: "user" | "attacker";
  simChangedAt?: number;
  confirmedAt?: number;
}

function toSmsFactor(r: Row): SmsFactor {
  return {
    runId: r.run_id as string,
    username: r.username as string,
    phone: r.phone as string,
    simHolder: r.sim_holder as SmsFactor["simHolder"],
    simChangedAt: ms(r.sim_changed_at),
    confirmedAt: ms(r.confirmed_at),
  };
}

/** Adds a phone, unconfirmed, replacing any earlier one. The SIM starts with its owner. */
export async function saveSmsFactor(runId: string, username: string, phone: string): Promise<void> {
  await ready();
  await sql`
    insert into sms_factors (run_id, username_key, phone) values (${runId}, ${key(username)}, ${phone})
    on conflict (run_id, username_key) do update set
      phone = excluded.phone, sim_holder = 'user', sim_changed_at = null, confirmed_at = null, created_at = now()`;
}

export async function smsFactor(runId: string, username: string): Promise<SmsFactor | undefined> {
  await ready();
  const [r] = await sql`
    select f.*, a.username from sms_factors f join password_accounts a using (run_id, username_key)
    where f.run_id = ${runId} and f.username_key = ${key(username)}`;
  return r ? toSmsFactor(r) : undefined;
}

export async function confirmSmsFactor(runId: string, username: string): Promise<void> {
  await sql`update sms_factors set confirmed_at = now() where run_id = ${runId} and username_key = ${key(username)}`;
}

/** Moves the number's SIM: to the attacker (a SIM swap), or back to its owner. */
export async function setSimHolder(runId: string, username: string, holder: SmsFactor["simHolder"], changedAt: Date | null): Promise<void> {
  await sql`update sms_factors set sim_holder = ${holder}, sim_changed_at = ${changedAt} where run_id = ${runId} and username_key = ${key(username)}`;
}

export async function addSmsMessage(m: { runId: string; username: string; phone: string; deliveredTo: SmsFactor["simHolder"]; body: string }): Promise<void> {
  await sql`
    insert into sms_messages (run_id, username_key, phone, delivered_to, body)
    values (${m.runId}, ${key(m.username)}, ${m.phone}, ${m.deliveredTo}, ${m.body})`;
}

/** Texts that reached this SIM holder for the account, newest first. */
export async function smsMessages(runId: string, username: string, holder: SmsFactor["simHolder"], limit = 8): Promise<{ id: string; body: string; at: number }[]> {
  await ready();
  const rows = await sql`
    select id, body, created_at from sms_messages
    where run_id = ${runId} and username_key = ${key(username)} and delivered_to = ${holder}
    order by created_at desc limit ${limit}`;
  return rows.map((r) => ({ id: String(r.id), body: r.body as string, at: ms(r.created_at)! }));
}

// ---------- SAML ----------

export async function saveSamlRequest(r: { id: string; runId: string; idp: "mock" | "keycloak"; expiresAt: number }): Promise<void> {
  await ready();
  await sql`insert into saml_requests (id, run_id, idp, expires_at) values (${r.id}, ${r.runId}, ${r.idp}, ${new Date(r.expiresAt)})`;
}

/** The pending request this ID names, if any; it stays pending until answered. */
export async function samlRequest(id: string): Promise<{ id: string; runId: string; idp: "mock" | "keycloak" } | undefined> {
  await ready();
  const [r] = await sql`select id, run_id, idp from saml_requests where id = ${id} and expires_at > now()`;
  return r ? { id: r.id as string, runId: r.run_id as string, idp: r.idp as "mock" | "keycloak" } : undefined;
}

/** Marks a request answered: deleting it is what makes a second answer fail. */
export async function answerSamlRequest(id: string): Promise<boolean> {
  const rows = await sql`delete from saml_requests where id = ${id} returning id`;
  return rows.length === 1;
}

export async function saveSamlSettings(runId: string, settings: object): Promise<void> {
  await ready();
  await sql`
    insert into saml_runs (run_id, settings) values (${runId}, ${JSON.stringify(settings)}::jsonb)
    on conflict (run_id) do update set settings = excluded.settings, updated_at = now()`;
}

export async function samlRun(runId: string): Promise<{ settings?: Record<string, boolean>; lastResponse?: string }> {
  await ready();
  const [r] = await sql`select settings, last_response from saml_runs where run_id = ${runId}`;
  return r ? { settings: json<Record<string, boolean>>(r.settings), lastResponse: opt(r.last_response as string | null) } : {};
}

export async function saveLastSamlResponse(runId: string, xml: string, settings: object): Promise<void> {
  await sql`
    insert into saml_runs (run_id, settings, last_response) values (${runId}, ${JSON.stringify(settings)}::jsonb, ${xml})
    on conflict (run_id) do update set last_response = excluded.last_response, updated_at = now()`;
}

/** Records an assertion ID until it expires; true if it was already there. */
export async function seenAssertion(id: string, expiresAt: number): Promise<boolean> {
  const rows = await sql`
    insert into saml_seen (assertion_id, expires_at) values (${id}, ${new Date(expiresAt)})
    on conflict (assertion_id) do nothing returning assertion_id`;
  return rows.length === 0;
}
