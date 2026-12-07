"use client";

import { ACTORS, type FlowEvent } from "@/shared/events";

const ICON = { pass: "✓", fail: "✕", warn: "!", info: "i", skip: "–" } as const;
const name = (id: string) => ACTORS.find((a) => a.id === id)?.label ?? id;

export function Inspector({ event, index }: { event?: FlowEvent; index: number }) {
  if (!event) {
    return (
      <aside className="inspector empty-state">
        <h2>Inspector</h2>
        <p>Click an arrow to see what it carried: the decoded payload and every check, pass or fail.</p>
        <dl className="legend">
          <dt className="pass">✓</dt>
          <dd>check passed</dd>
          <dt className="fail">✕</dt>
          <dd>check failed; the rule ID points to the breaks catalog</dd>
          <dt className="warn">!</dt>
          <dd>warning, or an attack step</dd>
        </dl>
      </aside>
    );
  }
  return (
    <aside className="inspector">
      <p className="eyebrow">
        Step {index + 1} · {name(event.from)} → {name(event.to)} · {new Date(event.at).toLocaleTimeString()}
      </p>
      <h2 className={event.kind === "attack" ? "attack" : event.status}>{event.label}</h2>
      {event.traceId && <p className="trace">Trace {event.traceId}</p>}

      {event.checks && event.checks.length > 0 && (
        <section>
          <h3>Checks</h3>
          <ul className="checks">
            {event.checks.map((c) => (
              <li key={c.id} className={c.status}>
                <span className="icon" aria-label={c.status}>
                  {ICON[c.status]}
                </span>
                <div>
                  <span className="check-label">{c.label}</span>
                  {c.ruleId && <span className="rule">{c.ruleId}</span>}
                  {c.detail && <p className="check-detail">{c.detail}</p>}
                </div>
              </li>
            ))}
          </ul>
        </section>
      )}

      {event.payload && (
        <section>
          <h3>Payload</h3>
          <pre className="payload">{JSON.stringify(event.payload, null, 2)}</pre>
        </section>
      )}
    </aside>
  );
}
