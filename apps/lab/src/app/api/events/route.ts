import type { NextRequest } from "next/server";
import { history, subscribe } from "@/lib/events";
import { problem, validRunId } from "@/lib/http";
import type { FlowEvent } from "@/shared/events";

export const dynamic = "force-dynamic";

/** Server-sent events for one run: the history first, then live events. */
export function GET(req: NextRequest) {
  const runId = req.nextUrl.searchParams.get("run");
  if (!validRunId(runId)) return problem(400, "run must be 8-64 URL-safe characters");

  const enc = new TextEncoder();
  let cleanup = () => {};
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      const send = (e: FlowEvent) => {
        try {
          controller.enqueue(enc.encode(`id: ${e.id}\nevent: flow\ndata: ${JSON.stringify(e)}\n\n`));
        } catch {
          cleanup();
        }
      };
      controller.enqueue(enc.encode("retry: 2000\n\n"));
      for (const e of history(runId)) send(e);
      const unsubscribe = subscribe(runId, send);
      const ping = setInterval(() => {
        try {
          controller.enqueue(enc.encode(": ping\n\n"));
        } catch {
          cleanup();
        }
      }, 15_000);
      cleanup = () => {
        clearInterval(ping);
        unsubscribe();
      };
      req.signal.addEventListener("abort", () => {
        cleanup();
        try {
          controller.close();
        } catch {
          /* already closed */
        }
      });
    },
    cancel() {
      cleanup();
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-store, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    },
  });
}
