import { NextResponse, type NextRequest } from "next/server";
import { RUN_ID } from "@/shared/events";

export function json(body: unknown, status = 200, headers: Record<string, string> = {}) {
  return NextResponse.json(body, { status, headers: { "Cache-Control": "no-store", ...headers } });
}

export function problem(status: number, message: string, extra: Record<string, unknown> = {}, headers?: Record<string, string>) {
  return json({ error: message, ...extra }, status, headers);
}

export async function readJson<T>(req: NextRequest): Promise<T> {
  try {
    return (await req.json()) as T;
  } catch {
    return {} as T;
  }
}

export function validRunId(v: unknown): v is string {
  return typeof v === "string" && RUN_ID.test(v);
}

/** Same-origin check for state-changing requests (defense in depth beside SameSite cookies). */
export function sameOrigin(req: NextRequest, publicUrl: string): boolean {
  const origin = req.headers.get("origin");
  return !origin || origin === publicUrl || origin === new URL(req.url).origin;
}
