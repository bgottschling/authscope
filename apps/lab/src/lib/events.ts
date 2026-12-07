// Per-run event streams. Every server-side step emits a FlowEvent; the
// browser receives them over server-sent events and draws one arrow each.

import { trace } from "@opentelemetry/api";
import type { FlowEvent } from "@/shared/events";
import { randomId } from "./store";

type Listener = (e: FlowEvent) => void;

interface Bus {
  history: Map<string, FlowEvent[]>;
  listeners: Map<string, Set<Listener>>;
}

const g = globalThis as unknown as { __authscopeBus?: Bus };
const bus: Bus = (g.__authscopeBus ??= { history: new Map(), listeners: new Map() });

const MAX_HISTORY = 300;
const MAX_RUNS = 500;

export function emit(e: Omit<FlowEvent, "id" | "at" | "traceId"> & { at?: number }): FlowEvent {
  const traceId = trace.getActiveSpan()?.spanContext().traceId;
  const event: FlowEvent = { id: randomId(9), at: e.at ?? Date.now(), traceId, ...e };
  let h = bus.history.get(e.runId);
  if (!h) {
    if (bus.history.size >= MAX_RUNS) bus.history.delete(bus.history.keys().next().value!);
    h = [];
    bus.history.set(e.runId, h);
  }
  h.push(event);
  if (h.length > MAX_HISTORY) h.shift();
  for (const l of bus.listeners.get(e.runId) ?? []) l(event);
  return event;
}

export function history(runId: string): FlowEvent[] {
  return bus.history.get(runId) ?? [];
}

export function subscribe(runId: string, l: Listener): () => void {
  let set = bus.listeners.get(runId);
  if (!set) bus.listeners.set(runId, (set = new Set()));
  set.add(l);
  return () => {
    set!.delete(l);
    if (set!.size === 0) bus.listeners.delete(runId);
  };
}
