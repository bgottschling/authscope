import type { NextRequest, NextResponse } from "next/server";
import { config } from "./config";
import { deleteSessionByToken, hashToken, insertSession, randomId, sessionByToken, sweep, type Session } from "./store";

export async function getSession(req: NextRequest): Promise<Session | undefined> {
  return sessionFromCookieValue(req.cookies.get(config.session.cookie)?.value);
}

export async function sessionFromCookieValue(value: string | undefined): Promise<Session | undefined> {
  await sweep();
  return value ? sessionByToken(value) : undefined;
}

/** Stores the session (by the hash of its token) and sets the cookie on the response. */
export async function createSession(res: NextResponse, s: Omit<Session, "idHash" | "createdAt" | "expiresAt">): Promise<Session> {
  const token = randomId(32);
  const now = Date.now();
  const session: Session = { ...s, idHash: hashToken(token), createdAt: now, expiresAt: now + config.session.lifetimeSeconds * 1000 };
  await insertSession(session);
  res.cookies.set(config.session.cookie, token, {
    httpOnly: true,
    secure: config.secure,
    sameSite: "lax",
    path: "/",
    maxAge: config.session.lifetimeSeconds,
  });
  return session;
}

/** The code-step ticket after a right password: short-lived, HttpOnly, and no session. */
export function setMfaCookie(res: NextResponse, ticket: string) {
  res.cookies.set(config.session.mfaCookie, ticket, { httpOnly: true, secure: config.secure, sameSite: "lax", path: "/", maxAge: config.session.mfaSeconds });
}

export function clearMfaCookie(res: NextResponse) {
  res.cookies.set(config.session.mfaCookie, "", { httpOnly: true, secure: config.secure, sameSite: "lax", path: "/", maxAge: 0 });
}

export async function clearSession(req: NextRequest, res: NextResponse) {
  const token = req.cookies.get(config.session.cookie)?.value;
  if (token) await deleteSessionByToken(token);
  res.cookies.set(config.session.cookie, "", { httpOnly: true, secure: config.secure, sameSite: "lax", path: "/", maxAge: 0 });
}

/** What the inspector shows about a session: never the cookie value itself. */
export function describeSession(s: Session) {
  const now = Date.now();
  return {
    cookie: `${config.session.cookie} (HttpOnly; ${config.secure ? "Secure; " : ""}SameSite=Lax; Path=/)`,
    storedAs: `SHA-256 of the cookie value (${s.idHash.slice(0, 8)}…), never the value itself`,
    method: s.method,
    subject: s.subject,
    created: new Date(s.createdAt).toISOString(),
    expiresIn: `${Math.max(0, Math.round((s.expiresAt - now) / 1000))}s of ${config.session.lifetimeSeconds}s`,
    lastUserVerified: s.lastUserVerifiedAt ? `${Math.round((now - s.lastUserVerifiedAt) / 1000)}s ago` : "never",
    verifiedPerson: s.verifiedPerson,
  };
}
