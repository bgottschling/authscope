// Runs, as the stage plays them. A take is what one press of a button
// recorded: a sign-in (across its steps) or an attack. The server streams
// events for the whole lab run; each event joins the take that was open
// when it arrived.

import type { FlowEvent } from "@/shared/events";

export type Mode = "normal" | "attack";
export type Prediction = "in" | "out";

export interface Take {
  id: string;
  module: string;
  /** Set when the action says what it is; otherwise read from the events. */
  mode?: Mode;
  rule?: string;
  title?: string;
  /** Set by the module when the API says how an attack ended. */
  verdict?: { landed: boolean; headline: string };
  eventIds: string[];
  prediction?: Prediction;
  startedAt: number;
}

export interface ResolvedTake extends Omit<Take, "mode"> {
  mode: Mode;
  events: FlowEvent[];
}

export const isAttackEvent = (e: FlowEvent) => e.kind === "attack" || e.from === "attacker" || e.to === "attacker";

export function resolve(t: Take, byId: ReadonlyMap<string, FlowEvent>): ResolvedTake {
  const events = t.eventIds.map((id) => byId.get(id)).filter((e): e is FlowEvent => Boolean(e));
  return { ...t, events, mode: t.mode ?? (events.some(isAttackEvent) ? "attack" : "normal") };
}

/** The step where the app decides: its own check of what arrived. Predictions are asked just before it. */
export function decidingIndex(events: readonly FlowEvent[]): number {
  const i = events.findIndex((e) => e.kind === "note" && e.from === "app" && e.to === "app" && (e.checks?.length ?? 0) > 0);
  return i >= 0 ? i : events.length - 1;
}

export type Ending = "landed" | "stopped" | "done" | "refused";

/** How a run ended: the module's own verdict when it has one, else the last step's status. */
export function ending(t: ResolvedTake): { kind: Ending; headline: string } | undefined {
  const last = t.events.at(-1);
  if (!last) return undefined;
  if (t.mode === "attack") {
    if (t.verdict) return { kind: t.verdict.landed ? "landed" : "stopped", headline: t.verdict.headline };
    return { kind: last.status === "fail" ? "landed" : "stopped", headline: last.label };
  }
  return { kind: last.status === "fail" ? "refused" : "done", headline: last.label };
}

/** A step's place in a run, so the same step can be found in another run: where it went, and what it was. */
export function stepKey(e: FlowEvent): string {
  const to = e.to === "attacker" ? "browser" : e.to;
  return `${to}|${e.label.split(/[:(]/)[0]!.trim().toLowerCase()}`;
}

/** The index of the matching step in another run; the two runs' last steps always face each other. */
export function matchStep(events: readonly FlowEvent[], i: number, other: readonly FlowEvent[]): number {
  if (i < 0 || !other.length) return -1;
  if (i === events.length - 1) return other.length - 1;
  const key = stepKey(events[i]!);
  return other.findIndex((o, j) => j < other.length - 1 && stepKey(o) === key);
}

export interface CheckRow {
  id: string;
  label: string;
  a?: string;
  b?: string;
  ruleId?: string;
  differs: boolean;
}

/** The checks two steps ran, side by side by check ID, marking those that came out differently. */
export function diffChecks(a?: FlowEvent, b?: FlowEvent): CheckRow[] {
  const rows = new Map<string, CheckRow>();
  for (const c of a?.checks ?? []) rows.set(c.id, { id: c.id, label: c.label, a: c.status, ruleId: c.ruleId, differs: true });
  for (const c of b?.checks ?? []) {
    const r = rows.get(c.id);
    if (r) Object.assign(r, { b: c.status, ruleId: r.ruleId ?? c.ruleId });
    else rows.set(c.id, { id: c.id, label: c.label, b: c.status, ruleId: c.ruleId, differs: true });
  }
  for (const r of rows.values()) r.differs = r.a !== r.b;
  return [...rows.values()];
}

/** Steps with no counterpart in the other run: where the two runs part. */
export function uniqueSteps(events: readonly FlowEvent[], other: readonly FlowEvent[]): Set<number> {
  const keys = new Set(other.slice(0, -1).map(stepKey));
  const out = new Set<number>();
  events.forEach((e, i) => {
    if (i < events.length - 1 && !keys.has(stepKey(e))) out.add(i);
  });
  return out;
}

const storeKey = (runId: string) => `authscope-takes:${runId}`;

export function loadTakes(runId: string): Take[] {
  try {
    const v = JSON.parse(sessionStorage.getItem(storeKey(runId)) ?? "[]") as unknown;
    return Array.isArray(v) ? (v as Take[]) : [];
  } catch {
    return [];
  }
}

export function saveTakes(runId: string, takes: readonly Take[]) {
  try {
    sessionStorage.setItem(storeKey(runId), JSON.stringify(takes.slice(-40)));
  } catch {
    /* storage full or off: the runs just won't survive a reload */
  }
}
