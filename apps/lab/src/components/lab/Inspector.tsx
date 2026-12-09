"use client";

import type { Check } from "@authscope/engine";
import { ACTORS, type FlowEvent } from "@/shared/events";
import { diffChecks } from "./takes";

const ICON = { pass: "✓", fail: "✕", warn: "!", info: "i", skip: "–" } as const;
const STATUS = { pass: "passed", fail: "failed", warn: "warning", info: "note", skip: "skipped" } as const;
const name = (id: string) => ACTORS.find((a) => a.id === id)?.label ?? id;

type Status = keyof typeof ICON;
const icon = (s?: string) => (s && s in ICON ? ICON[s as Status] : "·");

function CheckList({ checks }: { checks: readonly Check[] }) {
  return (
    <ul className="checks">
      {checks.map((c) => (
        <li key={c.id} className={c.status}>
          <span className="icon" aria-label={STATUS[c.status]}>
            {ICON[c.status]}
          </span>
          <div>
            <span className="check-label">{c.label}</span>
            {c.ruleId && <code className="rule">{c.ruleId}</code>}
            {c.detail && <p className="check-detail">{c.detail}</p>}
          </div>
        </li>
      ))}
    </ul>
  );
}

const isXml = (k: string, v: unknown) => typeof v === "string" && v.trimStart().startsWith("<") && v.length > 80;

function Value({ v, depth }: { v: unknown; depth: number }) {
  if (v === null || v === undefined) return <span className="mute">none</span>;
  if (typeof v !== "object") return <span>{String(v)}</span>;
  if (depth > 2) return <code className="json">{JSON.stringify(v)}</code>;
  if (Array.isArray(v)) {
    if (v.every((x) => typeof x !== "object")) return <span>{v.join(", ")}</span>;
    return (
      <ol className="kv-list">
        {v.map((x, i) => (
          <li key={i}>
            <Value v={x} depth={depth + 1} />
          </li>
        ))}
      </ol>
    );
  }
  return (
    <dl className="kv">
      {Object.entries(v as Record<string, unknown>).map(([k, x]) => (
        <div key={k}>
          <dt>{k}</dt>
          <dd>
            <Value v={x} depth={depth + 1} />
          </dd>
        </div>
      ))}
    </dl>
  );
}

function Payload({ payload }: { payload: Record<string, unknown> }) {
  const entries = Object.entries(payload);
  const xml = entries.filter(([k, v]) => isXml(k, v)) as [string, string][];
  const rest = Object.fromEntries(entries.filter(([k, v]) => !isXml(k, v)));
  return (
    <>
      {Object.keys(rest).length > 0 && <Value v={rest} depth={0} />}
      {xml.map(([k, v]) => (
        <details key={k} className="xml">
          <summary>{k === "xml" ? "The XML" : k}</summary>
          <pre className="payload">{v}</pre>
        </details>
      ))}
    </>
  );
}

function Wire({ event, index, total }: { event: FlowEvent; index: number; total: number }) {
  return (
    <>
      <p className="eyebrow">
        Step {index + 1} of {total} · {name(event.from)} → {name(event.to)}
      </p>
      <h4 className={`wire-title ${event.kind === "attack" || event.from === "attacker" ? "move" : (event.status ?? "")}`}>{event.label}</h4>
      {event.payload ? <Payload payload={event.payload} /> : <p className="mute">Nothing more on the wire at this step.</p>}
      {event.traceId && <p className="trace">Trace {event.traceId}</p>}
    </>
  );
}

/** The step on stage: what crossed the wire, and every check the app ran on it. */
export function StepInspector({
  event,
  index,
  total,
  against,
}: {
  event?: FlowEvent;
  index: number;
  total: number;
  /** In the attack run: the same step in the latest normal run, if there is one. */
  against?: { hasNormal: boolean; event?: FlowEvent };
}) {
  if (!event) {
    return (
      <section className="inspector" aria-label="Inspector">
        <div className="insp-col">
          <h3>On the wire</h3>
          <p className="mute">Each step's message appears here: the decoded payload, and every check the app ran, pass or fail.</p>
        </div>
      </section>
    );
  }
  const rows = against?.event ? diffChecks(against.event, event).filter((r) => r.differs) : [];
  return (
    <section className="inspector" aria-label="Inspector">
      <div className="insp-col">
        <h3>On the wire</h3>
        <Wire event={event} index={index} total={total} />
      </div>
      <div className="insp-col">
        <h3>Checks</h3>
        {event.checks?.length ? <CheckList checks={event.checks} /> : <p className="mute">No checks at this step: it carries a message on.</p>}
        {against && (
          <>
            <h3>Against the normal run</h3>
            {!against.hasNormal ? (
              <p className="mute">Record a normal run to compare this step with it.</p>
            ) : !against.event ? (
              <p className="only">Only in the attack run: the normal run has no step like this.</p>
            ) : rows.length ? (
              <ul className="diff">
                {rows.map((r) => (
                  <li key={r.id}>
                    <span className="diff-label">{r.label}</span>
                    <span className="diff-pair">
                      <span className={r.a}>{icon(r.a)} normal</span>
                      <span className={r.b}>{icon(r.b)} here</span>
                    </span>
                    {r.ruleId && <code className="rule">{r.ruleId}</code>}
                  </li>
                ))}
              </ul>
            ) : event.checks?.length ? (
              <p className="mute">Same checks, same results as the normal run.</p>
            ) : (
              <p className="mute">In the normal run: {against.event.label}</p>
            )}
          </>
        )}
      </div>
    </section>
  );
}

/** Side by side: the step picked in one run, and its counterpart in the other. */
export function CompareInspector({ a, b }: { a?: FlowEvent; b?: FlowEvent }) {
  const rows = diffChecks(a, b);
  return (
    <section className="inspector" aria-label="Inspector">
      {(
        [
          ["Normal run", a],
          ["Attack run", b],
        ] as const
      ).map(([title, e], col) => (
        <div className="insp-col" key={title}>
          <h3>{title}</h3>
          {e ? (
            <>
              <p className="eyebrow">
                {name(e.from)} → {name(e.to)}
              </p>
              <h4 className="wire-title">{e.label}</h4>
              {rows.length > 0 && (
                <ul className="checks">
                  {rows.map((r) => {
                    const s = col === 0 ? r.a : r.b;
                    return (
                      <li key={r.id} className={`${s ?? "none"}${r.differs ? " differs" : ""}`}>
                        <span className="icon" aria-label={s ? STATUS[s as Status] : "not run"}>
                          {icon(s)}
                        </span>
                        <div>
                          <span className="check-label">{r.label}</span>
                          {r.differs && <span className="ne" aria-label="differs from the other run"> ≠</span>}
                          {r.ruleId && <code className="rule">{r.ruleId}</code>}
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </>
          ) : (
            <p className="mute">{a || b ? "No matching step in this run." : "Pick a step in either run."}</p>
          )}
        </div>
      ))}
    </section>
  );
}
