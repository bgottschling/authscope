"use client";

import { useEffect, useMemo, useRef } from "react";
import { ACTORS, type Actor, type FlowEvent } from "@/shared/events";

interface Props {
  events: readonly FlowEvent[];
  /** The step on stage. Later steps are not drawn. */
  current: number;
  onSelect: (i: number) => void;
  reduced: boolean;
  compact?: boolean;
  label: string;
  /** The step where the app decides, marked in amber. */
  decisive?: number;
  /** Steps the other run has no counterpart for, marked ≠. */
  marks?: ReadonlySet<number>;
  /** Draw every step without the travelling animation (side by side). */
  still?: boolean;
  /** The step picked in the side-by-side view. */
  selected?: number;
}

type Tone = "flow" | "move" | "fail" | "refused" | "warn";

function toneOf(e: FlowEvent): Tone {
  if (e.from === "attacker" || e.kind === "attack") return "move";
  if (e.status === "fail") return "fail";
  if (e.to === "attacker" && e.status === "pass") return "refused";
  if (e.status === "warn") return "warn";
  return "flow";
}

/** One lane per actor, one arrow per step, drawn up to the step on stage. */
export function SequenceDiagram({ events, current, onSelect, reduced, compact, label, decisive, marks, still, selected }: Props) {
  const box = useRef<HTMLDivElement>(null);
  const laneW = compact ? 128 : 164;
  const rowH = compact ? 50 : 58;
  const headH = 54;
  const padX = 22;

  const lanes = useMemo(() => {
    const used = new Set<Actor>();
    for (const e of events) used.add(e.from).add(e.to);
    if (!used.has("attacker")) used.add("browser");
    used.add("app");
    const order: Actor[] = ["attacker", ...ACTORS.map((a) => a.id).filter((a) => a !== "attacker")];
    return order.filter((a) => used.has(a)).map((id) => ({ id, label: ACTORS.find((a) => a.id === id)!.label }));
  }, [events]);

  const x = (a: Actor) => padX + laneW / 2 + lanes.findIndex((l) => l.id === a) * laneW;
  const width = padX * 2 + lanes.length * laneW;
  const shown = Math.min(current, events.length - 1);
  const height = headH + Math.max(shown + 1, 3) * rowH + 18;

  useEffect(() => {
    if (still) return;
    box.current?.querySelector<SVGGElement>('[aria-current="step"]')?.scrollIntoView({ block: "nearest", behavior: reduced ? "auto" : "smooth" });
  }, [shown, still, reduced]);

  return (
    <div className="diagram" ref={box}>
      <svg viewBox={`0 0 ${width} ${height}`} width={width} height={height} role="group" aria-label={label} className="diagram-svg">
        {lanes.map((l) => (
          <g key={l.id} className={`lane ${l.id}`}>
            <line x1={x(l.id)} x2={x(l.id)} y1={40} y2={height - 6} className="lifeline" />
            <rect x={x(l.id) - laneW / 2 + 12} y={8} width={laneW - 24} height={32} className="lane-head" />
            <text x={x(l.id)} y={28.5} textAnchor="middle" className="lane-label">
              {l.label}
            </text>
          </g>
        ))}

        {events.slice(0, shown + 1).map((e, i) => {
          const y = headH + i * rowH + 30;
          const tone = toneOf(e);
          const x1 = x(e.from);
          const x2 = x(e.to);
          const self = e.from === e.to;
          const right = x2 > x1;
          const base = right ? x2 - 9 : x2 + 9;
          const isCurrent = i === shown && !still;
          const animate = isCurrent && !reduced;
          const text = `${e.label}`;
          const room = self ? width - x1 - 60 : Math.abs(x2 - x1) - 16;
          return (
            <g
              key={e.id}
              className={`step ${tone}${isCurrent || (still && selected === i) ? " current" : ""}${animate ? " animate" : ""}`}
              onClick={() => onSelect(i)}
              onKeyDown={(k) => (k.key === "Enter" || k.key === " ") && (k.preventDefault(), onSelect(i))}
              role="button"
              tabIndex={0}
              aria-current={isCurrent ? "step" : undefined}
              aria-label={`Step ${i + 1}: ${e.label}`}
            >
              <rect x={0} y={y - rowH / 2 - 2} width={width} height={rowH} className="step-band" />
              {(isCurrent || (still && selected === i)) && <rect x={0} y={y - rowH / 2 - 2} width={3} height={rowH} className="step-mark" />}
              {decisive === i && <rect x={8} y={y - 4} width={8} height={8} className="decisive-mark" />}
              {marks?.has(i) && (
                <text x={12} y={y + 4} textAnchor="middle" className="diff-mark">
                  ≠
                </text>
              )}
              {self ? (
                <>
                  <rect x={x1 - 3} y={y - 11} width={6} height={6} className="node" />
                  <path d={`M${x1 + 3} ${y - 8}H${x1 + 34}V${y + 8}H${x1 + 11}`} className="line" pathLength={1} />
                  <polygon points={`${x1 + 11},${y + 4} ${x1 + 3},${y + 8} ${x1 + 11},${y + 12}`} className="head" />
                </>
              ) : (
                <>
                  <rect x={x1 - 3} y={y - 3} width={6} height={6} className="node" />
                  <path d={`M${right ? x1 + 3 : x1 - 3} ${y}H${base}`} className="line" pathLength={1} />
                  <polygon points={`${base},${y - 4.5} ${x2},${y} ${base},${y + 4.5}`} className="head" />
                  {animate && (
                    <polygon
                      points="-6,-6 6,-6 6,2 2,6 -6,6"
                      className="token"
                      style={{ ["--x0" as string]: `${x1}px`, ["--x1" as string]: `${x2 - (right ? 8 : -8)}px`, ["--y" as string]: `${y}px` }}
                    />
                  )}
                </>
              )}
              <text x={self ? x1 + 44 : (x1 + x2) / 2} y={self ? y + 4 : y - 9} textAnchor={self ? "start" : "middle"} className="step-label">
                <tspan className="step-num">{i + 1}</tspan>
                {"  "}
                {truncate(text, room / (compact ? 6 : 6.4))}
              </text>
              {e.checks?.length ? (
                <text x={self ? x1 + 44 : (x1 + x2) / 2} y={self ? y + 19 : y + 17} textAnchor={self ? "start" : "middle"} className="step-checks">
                  {summarize(e)}
                </text>
              ) : null}
            </g>
          );
        })}
      </svg>
    </div>
  );
}

function truncate(s: string, n: number) {
  const max = Math.max(14, Math.floor(n));
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

export function summarize(e: FlowEvent) {
  const c = e.checks ?? [];
  const fail = c.filter((x) => x.status === "fail").length;
  const warn = c.filter((x) => x.status === "warn").length;
  const pass = c.filter((x) => x.status === "pass").length;
  return [pass && `${pass} passed`, fail && `${fail} failed`, warn && `${warn} warning${warn > 1 ? "s" : ""}`].filter(Boolean).join(" · ");
}
