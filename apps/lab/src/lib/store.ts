// In-memory state. A restart clears everything, which suits a lab.
// Kept on globalThis so dev-mode hot reloads don't wipe it.

import type { CredentialPublicKey } from "@authscope/engine/passkey";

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
  id: string;
  userId?: string;
  method: "passkey" | "oidc";
  subject: string;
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
  sessionId?: string;
  expiresAt: number;
}

export interface PendingOidc {
  runId: string;
  state: string;
  nonce: string;
  codeVerifier: string;
  codeChallenge: string;
  attack?: string;
  expiresAt: number;
}

interface Store {
  users: Map<string, User>;
  usersByName: Map<string, string>;
  sessions: Map<string, Session>;
  challenges: Map<string, PendingChallenge>;
  usedChallenges: Set<string>;
  oidc: Map<string, PendingOidc>;
  /** The last registration response per run, kept so the replay toggle can resend it. */
  lastRegistration: Map<string, unknown>;
}

const g = globalThis as unknown as { __authscopeStore?: Store };
export const store: Store = (g.__authscopeStore ??= {
  users: new Map(),
  usersByName: new Map(),
  sessions: new Map(),
  challenges: new Map(),
  usedChallenges: new Set(),
  oidc: new Map(),
  lastRegistration: new Map(),
});

export function randomId(bytes = 16): string {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(bytes))).toString("base64url");
}

/** Drops expired challenges, OIDC requests and sessions. Cheap enough to run on each request. */
export function sweep(now = Date.now()) {
  for (const [k, v] of store.challenges) if (v.expiresAt < now) store.challenges.delete(k);
  for (const [k, v] of store.oidc) if (v.expiresAt < now) store.oidc.delete(k);
  for (const [k, v] of store.sessions) if (v.expiresAt < now) store.sessions.delete(k);
  if (store.usedChallenges.size > 5000) store.usedChallenges.clear();
}
