// The lab's Postgres connection, schema migrations and cleanup.
//
// Connection settings come from the standard libpq variables (PGHOST, PGPORT,
// PGDATABASE, PGUSER, PGPASSWORD), so no URL with a password in it is ever
// assembled. The app's role owns only its own database, and is no superuser.

import postgres from "postgres";

type Sql = postgres.Sql;

const g = globalThis as unknown as { __authscopeSql?: Sql; __authscopeReady?: Promise<void>; __authscopeReadyFor?: string };

/** One pool per process, kept across dev-mode hot reloads. */
export const sql: Sql = (g.__authscopeSql ??= postgres({
  max: Number(process.env.PGPOOL_MAX ?? 10),
  idle_timeout: 30,
  connect_timeout: 5,
  // Migrations print notices like "relation already exists, skipping".
  onnotice: () => {},
  connection: { application_name: "authscope-lab" },
}));

/**
 * Migrations run in order, once each, in one transaction under an advisory
 * lock: two replicas starting together can't both apply them. They are kept in
 * code rather than .sql files so Next's standalone build always ships them.
 * Never edit an applied migration; add a new one.
 */
const MIGRATIONS: { id: string; sql: string }[] = [
  {
    id: "0001_initial",
    sql: /* sql */ `
      create table users (
        id             text primary key,          -- WebAuthn user handle, base64url
        name           text not null,
        name_key       text not null unique,      -- lower(name): usernames are case-insensitive
        verified_claim text,                       -- the mock verifier's signed IAL2 claim (a JWT)
        created_at     timestamptz not null default now()
      );

      create table credentials (
        id                 text primary key,      -- credential ID, base64url
        user_id            text not null references users (id) on delete cascade,
        public_key         bytea not null,        -- COSE key, exactly as registered
        public_key_jwk     jsonb not null,        -- the same key as a JWK, for the inspector and cnf.jkt
        counter            bigint not null default 0,
        transports         text[] not null default '{}',
        aaguid             text not null,
        authenticator_name text,
        backed_up          boolean not null,
        created_at         timestamptz not null default now(),
        last_used_at       timestamptz
      );
      create index credentials_user_id on credentials (user_id);

      -- Sessions are found by a SHA-256 of the cookie value, so a copy of this
      -- table doesn't hand anyone a working session cookie.
      create table sessions (
        id_hash               text primary key,
        user_id               text references users (id) on delete cascade,
        method                text not null check (method in ('passkey', 'oidc')),
        subject               text not null,
        credential_id         text,
        verified_person       boolean not null default false,
        last_user_verified_at timestamptz,
        id_token_claims       jsonb,
        created_at            timestamptz not null default now(),
        expires_at            timestamptz not null
      );
      create index sessions_expires_at on sessions (expires_at);

      create table challenges (
        challenge       text primary key,
        kind            text not null check (kind in ('register', 'login', 'stepup')),
        run_id          text not null,
        user_id         text references users (id) on delete cascade,
        session_id_hash text,
        created_at      timestamptz not null default now(),
        expires_at      timestamptz not null
      );
      create index challenges_run on challenges (run_id, kind, expires_at desc);

      -- Spent challenges, so a replay is reported as a replay, not as "unknown".
      create table used_challenges (
        challenge text primary key,
        used_at   timestamptz not null default now()
      );

      create table oidc_requests (
        state          text primary key,
        run_id         text not null,
        nonce          text not null,
        code_verifier  text not null,
        code_challenge text not null,
        attack         text,
        created_at     timestamptz not null default now(),
        expires_at     timestamptz not null
      );

      -- The last registration response per run, which the replay toggle resends.
      create table last_registrations (
        run_id     text primary key,
        response   jsonb not null,
        created_at timestamptz not null default now()
      );
    `,
  },
  {
    // Sign-up through the IdP (prompt=create) as well as sign-in.
    id: "0002_oidc_intent",
    sql: `
      alter table oidc_requests
        add column intent text not null default 'signin' check (intent in ('signin', 'register'));
    `,
  },
  {
    // The passwords lab. Accounts belong to one run, so visitors can't guess
    // each other's, and they're swept after a day: the lab may store a
    // password in plain text on purpose.
    id: "0003_password_accounts",
    sql: `
      create table password_accounts (
        run_id       text not null,
        username_key text not null,
        username     text not null,
        storage      text not null check (storage in ('argon2id', 'sha256', 'plain')),
        secret       text not null,
        throttled    boolean not null default true,
        failed_count integer not null default 0,
        locked_until timestamptz,
        created_at   timestamptz not null default now(),
        primary key (run_id, username_key)
      );
      create index password_accounts_created_at on password_accounts (created_at);

      alter table sessions drop constraint sessions_method_check;
      alter table sessions add constraint sessions_method_check check (method in ('passkey', 'oidc', 'password'));
    `,
  },
  {
    // TOTP as a second factor on password accounts. The secret can't be
    // hashed (the server needs it to make codes), so the lab encrypts it, or
    // stores it in plain text when the learner asks to see why not.
    id: "0004_totp",
    sql: `
      create table totp_factors (
        run_id            text not null,
        username_key      text not null,
        secret            text not null,    -- base32, or v1.<iv>.<ciphertext> when encrypted
        encrypted         boolean not null,
        window_steps      integer not null check (window_steps between 0 and 10),
        throttle          text not null check (throttle in ('account', 'attempt', 'off')),
        replay_protection boolean not null,
        confirmed_at      timestamptz,      -- null until a code was typed back
        last_used_step    bigint,           -- the newest time step accepted
        failed_count      integer not null default 0,
        locked_until      timestamptz,
        created_at        timestamptz not null default now(),
        primary key (run_id, username_key),
        foreign key (run_id, username_key) references password_accounts (run_id, username_key) on delete cascade
      );

      create table recovery_codes (
        run_id       text not null,
        username_key text not null,
        code_hash    text not null,         -- SHA-256: the codes are random, so a fast hash is enough
        used_at      timestamptz,
        primary key (run_id, username_key, code_hash),
        foreign key (run_id, username_key) references totp_factors (run_id, username_key) on delete cascade
      );

      -- The password was right and a code is due. The browser holds the
      -- ticket in a short-lived cookie; this row holds its hash.
      create table mfa_tickets (
        ticket_hash  text primary key,
        run_id       text not null,
        username_key text not null,
        failed_count integer not null default 0,
        created_at   timestamptz not null default now(),
        expires_at   timestamptz not null,
        foreign key (run_id, username_key) references password_accounts (run_id, username_key) on delete cascade
      );
      create index mfa_tickets_expires_at on mfa_tickets (expires_at);

      -- Which lab account a session belongs to (run_id/username_key), so a
      -- password reset can end that account's sessions.
      alter table sessions add column account text;
      create index sessions_account on sessions (account) where account is not null;

      alter table sessions drop constraint sessions_method_check;
      alter table sessions add constraint sessions_method_check
        check (method in ('passkey', 'oidc', 'password', 'password+totp', 'email-code', 'magic-link'));
    `,
  },
  {
    // What the lab sends by email: sign-in codes, magic links and password
    // resets. Only a keyed hash of each code or token is stored. The settings
    // in force when it was sent travel with it, so using it later follows them.
    id: "0005_email_tokens",
    sql: `
      create table email_tokens (
        token_hash   text primary key,      -- HMAC-SHA256 under the app's key
        run_id       text not null,
        username_key text not null,
        purpose      text not null check (purpose in ('code', 'link', 'reset')),
        browser_hash text,                  -- links: the requesting browser's binding cookie, hashed
        one_click    boolean not null default false,
        single_use   boolean not null default true,
        max_attempts integer,               -- codes: wrong tries allowed; null is no limit
        attempts     integer not null default 0,
        sign_out_all boolean not null default true,
        used_at      timestamptz,
        created_at   timestamptz not null default now(),
        expires_at   timestamptz not null,
        foreign key (run_id, username_key) references password_accounts (run_id, username_key) on delete cascade
      );
      create index email_tokens_account on email_tokens (run_id, username_key, purpose, created_at desc);
      create index email_tokens_expires_at on email_tokens (expires_at);
    `,
  },
  {
    // Texted codes, over a simulated phone network: nothing is really sent.
    // Every number is from 555-0100 to 555-0199, reserved for fiction, and
    // the "SIM" can be moved to the attacker, which is what a SIM swap does.
    id: "0006_sms",
    sql: `
      create table sms_factors (
        run_id         text not null,
        username_key   text not null,
        phone          text not null,
        sim_holder     text not null default 'user' check (sim_holder in ('user', 'attacker')),
        sim_changed_at timestamptz,
        confirmed_at   timestamptz,
        created_at     timestamptz not null default now(),
        primary key (run_id, username_key),
        foreign key (run_id, username_key) references password_accounts (run_id, username_key) on delete cascade
      );

      -- What the simulated network delivered, and to whose SIM.
      create table sms_messages (
        id           bigserial primary key,
        run_id       text not null,
        username_key text not null,
        phone        text not null,
        delivered_to text not null check (delivered_to in ('user', 'attacker')),
        body         text not null,
        created_at   timestamptz not null default now()
      );
      create index sms_messages_account on sms_messages (run_id, username_key, created_at desc);

      -- Texted codes share the table of emailed ones.
      alter table email_tokens drop constraint email_tokens_purpose_check;
      alter table email_tokens add constraint email_tokens_purpose_check check (purpose in ('code', 'link', 'reset', 'sms'));

      alter table sessions drop constraint sessions_method_check;
      alter table sessions add constraint sessions_method_check
        check (method in ('passkey', 'oidc', 'password', 'password+totp', 'password+sms', 'email-code', 'magic-link'));
    `,
  },
  {
    // SAML: the lab as a service provider. Requests it sent (for InResponseTo),
    // each run's SP settings and last response (the attacks start from it),
    // and the replay cache of assertion IDs.
    id: "0007_saml",
    sql: `
      create table saml_requests (
        id         text primary key,          -- the AuthnRequest ID
        run_id     text not null,
        idp        text not null check (idp in ('mock', 'keycloak')),
        created_at timestamptz not null default now(),
        expires_at timestamptz not null
      );

      create table saml_runs (
        run_id        text primary key,
        settings      jsonb not null,
        last_response text,
        updated_at    timestamptz not null default now()
      );

      create table saml_seen (
        assertion_id text primary key,
        expires_at   timestamptz not null
      );

      alter table sessions drop constraint sessions_method_check;
      alter table sessions add constraint sessions_method_check
        check (method in ('passkey', 'oidc', 'password', 'password+totp', 'password+sms', 'email-code', 'magic-link', 'saml'));
    `,
  },
];

/** An arbitrary constant: the key of the advisory lock that serializes migrations. */
const MIGRATION_LOCK = 4_172_640_001;

async function migrate() {
  await sql.begin(async (tx) => {
    await tx`select pg_advisory_xact_lock(${MIGRATION_LOCK}::int8)`;
    await tx`create table if not exists schema_migrations (id text primary key, applied_at timestamptz not null default now())`;
    const applied = new Set((await tx<{ id: string }[]>`select id from schema_migrations`).map((r) => r.id));
    for (const m of MIGRATIONS) {
      if (applied.has(m.id)) continue;
      await tx.unsafe(m.sql);
      await tx`insert into schema_migrations (id) values (${m.id})`;
      console.log(JSON.stringify({ level: "info", msg: "applied migration", id: m.id }));
    }
  });
}

/**
 * Resolves once the schema is current. Every data access awaits it, so the
 * first request after a start waits for migrations instead of failing. A
 * failure is retried on the next call rather than cached.
 */
export function ready(): Promise<void> {
  // Keyed by the newest migration: a dev server that hot-reloads code with a
  // new migration (globalThis survives the reload) runs it instead of skipping it.
  const latest = MIGRATIONS.at(-1)!.id;
  if (g.__authscopeReadyFor !== latest) {
    g.__authscopeReadyFor = latest;
    g.__authscopeReady = undefined;
  }
  g.__authscopeReady ??= migrate().catch((e) => {
    g.__authscopeReady = undefined;
    throw e;
  });
  return g.__authscopeReady;
}

let lastSweep = 0;

/** Deletes expired challenges, OIDC requests, sessions, code-step tickets and day-old password accounts, at most once a minute. */
export async function sweep(now = Date.now()) {
  if (now - lastSweep < 60_000) return;
  lastSweep = now;
  await ready();
  await sql`delete from challenges where expires_at < now()`;
  await sql`delete from oidc_requests where expires_at < now()`;
  await sql`delete from sessions where expires_at < now()`;
  await sql`delete from used_challenges where used_at < now() - interval '1 day'`;
  await sql`delete from last_registrations where created_at < now() - interval '1 day'`;
  await sql`delete from password_accounts where created_at < now() - interval '1 day'`;
  await sql`delete from mfa_tickets where expires_at < now()`;
  await sql`delete from email_tokens where expires_at < now() - interval '1 day'`;
  await sql`delete from sms_messages where created_at < now() - interval '1 day'`;
  await sql`delete from saml_requests where expires_at < now()`;
  await sql`delete from saml_seen where expires_at < now()`;
  await sql`delete from saml_runs where updated_at < now() - interval '1 day'`;
}

/** For the readiness probe: the database answers and the schema is current. */
export async function checkDatabase(): Promise<void> {
  await ready();
  await sql`select 1`;
}
