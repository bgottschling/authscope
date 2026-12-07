import type { NextRequest, NextResponse } from "next/server";
import { config } from "./config";
import { randomId, store, sweep, type Session } from "./store";

export function getSession(req: NextRequest): Session | undefined {
  sweep();
  const id = req.cookies.get(config.session.cookie)?.value;
  return id ? store.sessions.get(id) : undefined;
}

export function sessionFromCookieValue(value: string | undefined): Session | undefined {
  sweep();
  return value ? store.sessions.get(value) : undefined;
}

export function createSession(res: NextResponse, s: Omit<Session, "id" | "createdAt" | "expiresAt">): Session {
  const now = Date.now();
  const session: Session = { ...s, id: randomId(24), createdAt: now, expiresAt: now + config.session.lifetimeSeconds * 1000 };
  store.sessions.set(session.id, session);
  res.cookies.set(config.session.cookie, session.id, {
    httpOnly: true,
    secure: config.secure,
    sameSite: "lax",
    path: "/",
    maxAge: config.session.lifetimeSeconds,
  });
  return session;
}

export function clearSession(req: NextRequest, res: NextResponse) {
  const id = req.cookies.get(config.session.cookie)?.value;
  if (id) store.sessions.delete(id);
  res.cookies.set(config.session.cookie, "", { httpOnly: true, secure: config.secure, sameSite: "lax", path: "/", maxAge: 0 });
}

/** What the inspector shows about a session: never the cookie value itself. */
export function describeSession(s: Session) {
  const now = Date.now();
  return {
    cookie: `${config.session.cookie} (HttpOnly; ${config.secure ? "Secure; " : ""}SameSite=Lax; Path=/)`,
    method: s.method,
    subject: s.subject,
    created: new Date(s.createdAt).toISOString(),
    expiresIn: `${Math.max(0, Math.round((s.expiresAt - now) / 1000))}s of ${config.session.lifetimeSeconds}s`,
    lastUserVerified: s.lastUserVerifiedAt ? `${Math.round((now - s.lastUserVerifiedAt) / 1000)}s ago` : "never",
    verifiedPerson: s.verifiedPerson,
  };
}
