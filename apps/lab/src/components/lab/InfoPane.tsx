"use client";

import { useState } from "react";
import { ACTORS, type FlowEvent } from "@/shared/events";
import { summarize } from "../SequenceDiagram";
import { LIBRARY, segments, type LibraryCase } from "./case-library";
import { casesFor, type Case } from "./cases";
import type { Term } from "./modules";
import type { Player } from "./player";
import type { ResolvedTake } from "./takes";

const name = (id: string) => ACTORS.find((a) => a.id === id)?.label ?? id;

function chip(e: FlowEvent) {
  if (e.from === "attacker" || e.kind === "attack") return ["move", "Attacker"];
  if (e.checks?.length) return [e.status ?? "", summarize(e) || "Checked"];
  if (e.status === "fail") return ["fail", "Failed"];
  return ["", e.kind === "response" ? "Response" : e.kind === "note" ? "Note" : "Request"];
}

function CaseCard({ c }: { c: Case }) {
  return (
    <article className="case">
      <div className="case-meta">
        <span>{c.when}</span>
        {c.rules[0] && <code>{c.rules[0]}</code>}
      </div>
      <h4>{c.title}</h4>
      <p>{c.text}</p>
      <a href={c.href} target="_blank" rel="noopener noreferrer">
        {c.source} ↗
      </a>
    </article>
  );
}

function MoreCase({ c }: { c: LibraryCase }) {
  return (
    <article className="case compact">
      <div className="case-meta">
        <span>
          {c.name} · {c.when}
        </span>
        {c.rules[0] && <code>{c.rules[0]}</code>}
      </div>
      <p>{segments(c.text).map(({ part, code }, i) => (code ? <code key={i}>{part}</code> : part))}</p>
      {c.sources[0] && (
        <a href={c.sources[0].href} target="_blank" rel="noopener noreferrer">
          {c.sources[0].label} ↗
        </a>
      )}
    </article>
  );
}

interface Props {
  module: string;
  take?: ResolvedTake;
  player: Player;
  terms: readonly Term[];
  /** The attack picked on the left, for modules that know it. */
  rule?: string;
  expert: boolean;
  compare: boolean;
}

export function InfoPane({ module, take, player, terms, rule, expert, compare }: Props) {
  const [tab, setTab] = useState<"steps" | "cases">("steps");
  const cases = casesFor(module);
  const current = take?.events[player.step];
  const text = current ? `${current.label} ${JSON.stringify(current.payload ?? {})} ${current.from} ${current.to}` : "";
  const here = current ? terms.filter((t) => t.match.test(text)).slice(0, 4) : [];
  const caseRule = take?.mode === "attack" ? take.rule : rule;
  const pinned = caseRule ? casesFor(module, caseRule) : [];
  // The rest of the module's cases from the library, skipping any already shown as a card; this attack's rule first.
  const featured = new Set(cases.map((c) => c.href));
  const more = LIBRARY.filter((c) => c.module === module && !c.unchecked && !c.sources.some((x) => featured.has(x.href))).sort(
    (a, b) => Number(Boolean(caseRule && b.rules.includes(caseRule))) - Number(Boolean(caseRule && a.rules.includes(caseRule))),
  );
  const anyCases = cases.length + more.length > 0;
  const open = expert || Boolean(take?.prediction) || (take?.mode === "attack" && !player.waiting && player.step === take.events.length - 1);
  const hidden = take ? take.events.length - 1 - player.limit : 0;

  return (
    <aside className="pane info" aria-label="Information">
      <div className="tabs" role="tablist" aria-label="Information">
        <button role="tab" aria-selected={tab === "steps"} onClick={() => setTab("steps")}>
          Steps
        </button>
        {anyCases && (
          <button role="tab" aria-selected={tab === "cases"} onClick={() => setTab("cases")}>
            Real cases
          </button>
        )}
      </div>

      {tab === "cases" && anyCases ? (
        <div className="cases-list" role="tabpanel">
          <p className="mute">Each case links to its primary source: the advisory, the CVE record, the researchers&apos; write-up.</p>
          {[...pinned, ...cases.filter((c) => !pinned.includes(c))].map((c) => (
            <CaseCard key={c.id} c={c} />
          ))}
          {more.length > 0 && <h3 className="more-cases">{cases.length ? "More cases" : "Cases"}</h3>}
          {more.map((c) => (
            <MoreCase key={`${c.name}-${c.when}`} c={c} />
          ))}
          <a className="all-cases" href={`/cases#${module}`}>
            All real cases, by module →
          </a>
        </div>
      ) : (
        <div role="tabpanel" className="steps-panel">
          {compare ? (
            <p className="mute">Side by side, steps marked ≠ happen in one run only. Pick a step in either run to see it next to its counterpart below.</p>
          ) : !take ? (
            <p className="mute">The steps of the run on stage are listed here as it plays.</p>
          ) : (
            <ol className="step-list">
              {take.events.slice(0, player.limit + 1).map((e, i) => {
                const [tone, label] = chip(e);
                return (
                  <li key={e.id}>
                    <button aria-current={i === player.step ? "step" : undefined} className={i > player.step ? "later" : ""} onClick={() => player.go(i)}>
                      <span className="n">{i + 1}</span>
                      <span className="what">{e.label}</span>
                      <span className="meta">
                        {name(e.from)} → {name(e.to)}
                        <span className={`chip ${tone}`}>{label}</span>
                      </span>
                    </button>
                  </li>
                );
              })}
              {hidden > 0 && (
                <li className="masked">
                  <span className="n">{player.limit + 2}</span>
                  <span className="what">
                    {hidden} more step{hidden === 1 ? "" : "s"}, hidden until you predict
                  </span>
                </li>
              )}
            </ol>
          )}

          {here.length > 0 && (
            <section className="terms">
              <h3>Terms at this step</h3>
              <dl>
                {here.map((t) => (
                  <div key={t.term}>
                    <dt>{t.term}</dt>
                    <dd>{t.text}</dd>
                  </div>
                ))}
              </dl>
            </section>
          )}

          {pinned.length > 0 && !compare && (
            <section className={`teaser${open ? "" : " locked"}`}>
              <h3>{open ? "This happened" : "A real case"}</h3>
              {open ? (
                <CaseCard c={pinned[0]!} />
              ) : (
                <p className="mute">
                  A real {caseRule} attack is pinned to this run. It opens once you have predicted the deciding step, or watched the attack run to its end.
                </p>
              )}
            </section>
          )}
        </div>
      )}
    </aside>
  );
}
