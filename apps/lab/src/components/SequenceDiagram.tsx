"use client";

import { useEffect, useMemo, useRef } from "react";
import { ACTORS, type Actor, type FlowEvent } from "@/shared/events";

const LANE_W = 150;
const HEAD_H = 46;
const ROW_H = 46;
const PAD_X = 20;

interface Props {
  events: FlowEvent[];
  selectedId?: string;
  onSelect: (id: string) => void;
}

/** One lane per actor, one arrow per event, drawn as events arrive. */
export function SequenceDiagram({ events, selectedId, onSelect }: Props) {
  const scroller = useRef<HTMLDivElement>(null);

  const lanes = useMemo(() => {
    const used = new Set<Actor>(["browser", "authenticator", "app", "idp"]);
    for (const e of events) {
      used.add(e.from);
      used.add(e.to);
    }
    return ACTORS.filter((a) => used.has(a.id));
  }, [events]);
  const x = (a: Actor) => PAD_X + LANE_W / 2 + lanes.findIndex((l) => l.id === a) * LANE_W;
  const width = PAD_X * 2 + lanes.length * LANE_W;
  const height = HEAD_H + Math.max(events.length, 3) * ROW_H + 24;

  useEffect(() => {
    scroller.current?.scrollTo({ top: scroller.current.scrollHeight, behavior: "smooth" });
  }, [events.length]);

  return (
    <div className="diagram" ref={scroller}>
      <svg width={width} height={height} role="img" aria-label={`Sequence diagram, ${events.length} steps`}>
        <defs>
          {(["pass", "fail", "warn", "info", "attack"] as const).map((s) => (
            <marker key={s} id={`arrow-${s}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M0,0 L10,5 L0,10 z" className={`arrowhead ${s}`} />
            </marker>
          ))}
        </defs>

        {lanes.map((l) => (
          <g key={l.id}>
            <line x1={x(l.id)} x2={x(l.id)} y1={HEAD_H - 8} y2={height - 8} className={`lifeline ${l.id}`} />
            <rect x={x(l.id) - 62} y={6} width={124} height={28} rx={6} className={`lane-head ${l.id}`} />
            <text x={x(l.id)} y={25} textAnchor="middle" className="lane-label">
              {l.label}
            </text>
          </g>
        ))}

        {events.map((e, i) => {
          const y = HEAD_H + i * ROW_H + 28;
          const tone = e.kind === "attack" ? "attack" : (e.status ?? "info");
          const x1 = x(e.from);
          const x2 = x(e.to);
          const selected = e.id === selectedId;
          const self = e.from === e.to;
          const left = Math.min(x1, x2);
          const labelX = self ? x1 + 14 : (x1 + x2) / 2;
          return (
            <g
              key={e.id}
              className={`step ${tone}${selected ? " selected" : ""}`}
              onClick={() => onSelect(e.id)}
              role="button"
              tabIndex={0}
              aria-label={`${i + 1}. ${e.label}`}
              onKeyDown={(k) => (k.key === "Enter" || k.key === " ") && onSelect(e.id)}
            >
              <rect x={PAD_X / 2} y={y - 24} width={width - PAD_X} height={ROW_H - 4} rx={6} className="step-hit" />
              {self ? (
                <path d={`M${x1},${y - 6} h34 v14 h-30`} className="arrow" markerEnd={`url(#arrow-${tone})`} fill="none" />
              ) : (
                <line x1={x1} x2={x2 + (x2 > x1 ? -3 : 3)} y1={y} y2={y} className={`arrow ${e.kind}`} markerEnd={`url(#arrow-${tone})`} />
              )}
              <text x={self ? labelX + 26 : labelX} y={y - 8} textAnchor={self ? "start" : "middle"} className="step-label">
                <tspan className="step-num">{i + 1}.</tspan> {truncate(e.label, self ? 60 : Math.max(18, Math.abs(x2 - x1) / 6.2))}
              </text>
              {e.checks?.length ? (
                <text x={self ? labelX + 26 : left + Math.abs(x2 - x1) / 2} y={y + 15} textAnchor={self ? "start" : "middle"} className="step-checks">
                  {summarize(e)}
                </text>
              ) : null}
            </g>
          );
        })}
      </svg>
      {events.length === 0 && <p className="empty">Run a flow on the left. Each request appears here as an arrow; click one to inspect it.</p>}
    </div>
  );
}

function truncate(s: string, n: number) {
  const max = Math.floor(n);
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

function summarize(e: FlowEvent) {
  const c = e.checks ?? [];
  const fail = c.filter((x) => x.status === "fail").length;
  const warn = c.filter((x) => x.status === "warn").length;
  const pass = c.filter((x) => x.status === "pass").length;
  return [pass && `${pass} passed`, fail && `${fail} failed`, warn && `${warn} warning${warn > 1 ? "s" : ""}`].filter(Boolean).join(" · ");
}
