import type { NextRequest } from "next/server";
import { config } from "./config";
import { json, problem, sameOrigin } from "./http";
import { FlowError } from "./passkey";

/** Wraps a POST handler: same-origin check, and FlowErrors become JSON problems. */
export function post(handler: (req: NextRequest) => Promise<Response>) {
  return async (req: NextRequest) => {
    if (!sameOrigin(req, config.publicUrl)) return problem(403, "cross-origin request refused");
    try {
      return await handler(req);
    } catch (e) {
      if (e instanceof FlowError) return problem(e.status, e.message, {}, e.headers);
      console.error(e);
      return problem(500, (e as Error).message ?? "internal error");
    }
  };
}

export { json };
