"use client";

import { useCallback, useEffect, useState } from "react";
import type { ResolvedTake } from "./takes";

/** How long each step holds before the next, when a run plays itself. */
export const BEAT_MS = 1100;

interface Position {
  step: number;
  follow: boolean;
}

export interface Player {
  /** The step on stage, or -1 before the first. */
  step: number;
  /** The last step that may be shown: one before the deciding step while a prediction is pending. */
  limit: number;
  playing: boolean;
  /** Whether the stage is waiting for a prediction before it goes on. */
  waiting: boolean;
  back: () => void;
  next: () => void;
  replay: () => void;
  go: (i: number) => void;
}

/**
 * One playhead per run. A new run plays itself, a step per beat, and keeps
 * following as live steps arrive; stepping back stops that until the end is
 * reached again. In expert mode a run jumps straight to its last step.
 */
export function usePlayer(take: ResolvedTake | undefined, o: { gate?: number; expert: boolean }): Player {
  const [positions, setPositions] = useState<Record<string, Position>>({});
  const id = take?.id;
  const n = take?.events.length ?? 0;
  const pending = o.gate !== undefined;
  const limit = pending ? Math.min(n - 1, o.gate! - 1) : n - 1;
  const pos = (id && positions[id]) || { step: n ? 0 : -1, follow: true };
  const step = Math.min(pos.step < 0 && n ? 0 : pos.step, limit);

  const set = useCallback((p: Position) => id && setPositions((all) => ({ ...all, [id]: p })), [id]);

  useEffect(() => {
    if (!id || !pos.follow || step >= limit) return;
    const t = setTimeout(() => set({ step: o.expert ? limit : step + 1, follow: true }), o.expert ? 0 : BEAT_MS);
    return () => clearTimeout(t);
  }, [id, pos.follow, step, limit, o.expert, set]);

  return {
    step,
    limit,
    playing: pos.follow && step < limit,
    waiting: pending && step >= limit && n > 0,
    back: () => set({ step: Math.max(0, step - 1), follow: false }),
    next: () => set({ step: Math.min(limit, step + 1), follow: step + 1 >= limit }),
    replay: () => set({ step: 0, follow: true }),
    go: (i: number) => set({ step: Math.max(0, Math.min(limit, i)), follow: i >= limit }),
  };
}
