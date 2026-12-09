"use client";

import { SequenceDiagram } from "../SequenceDiagram";
import type { Player } from "./player";
import { decidingIndex, ending, uniqueSteps, type Mode, type Prediction, type ResolvedTake } from "./takes";

export type View = Mode | "compare";

const VIEWS: readonly (readonly [View, string])[] = [
  ["normal", "Normal run"],
  ["attack", "Attack run"],
  ["compare", "Side by side"],
];

interface Props {
  view: View;
  setView: (v: View) => void;
  moduleLabel: string;
  normal?: ResolvedTake;
  attack?: ResolvedTake;
  player: Player;
  expert: boolean;
  reduced: boolean;
  setReduced: (on: boolean) => void;
  onPredict: (takeId: string, p: Prediction) => void;
  compare: { normal: number; attack: number };
  onCompareSelect: (side: Mode, i: number) => void;
}

/** A finished sign-in's headline: "Signed in as alice" from "Signed in as alice by SAML (Set-Cookie: session)". */
const shorten = (s: string) => s.split(/ \(| by |, /)[0]!;

function Verdict({ take, compact }: { take: ResolvedTake; compact?: boolean }) {
  const end = ending(take);
  if (!end) return null;
  if (take.mode === "normal" && end.kind === "done" && !/^signed in/i.test(end.headline)) return null;
  const said = take.prediction;
  const landed = end.kind === "landed";
  return (
    <div className={`verdict ${end.kind}${compact ? " compact" : ""}`} role="status">
      <strong>{end.kind === "landed" ? "The attack worked" : end.kind === "stopped" ? "Stopped" : end.kind === "refused" ? "Refused" : "Normal run"}</strong>
      <span>{shorten(end.headline)}</span>
      {said && take.mode === "attack" && !compact && (
        <em>
          You predicted it would {said === "in" ? "let the attacker in" : "refuse it"}. {(said === "in") === landed ? "Right." : "Not this time."}
        </em>
      )}
    </div>
  );
}

function Predict({ onPick }: { onPick: (p: Prediction) => void }) {
  return (
    <div className="predict" role="group" aria-labelledby="predict-q">
      <p className="eyebrow">Predict the next step</p>
      <p id="predict-q">The app checks what arrived next. What will it do?</p>
      <div className="predict-row">
        <button className="choice" onClick={() => onPick("in")}>
          Let the attacker in
        </button>
        <button className="choice" onClick={() => onPick("out")}>
          Refuse it
        </button>
      </div>
    </div>
  );
}

function Empty({ text }: { text: string }) {
  return <p className="stage-empty">{text}</p>;
}

export function Stage(p: Props) {
  const shown = p.view === "attack" ? p.attack : p.view === "normal" ? p.normal : undefined;
  const n = shown?.events.length ?? 0;
  const { step, limit, waiting } = p.player;
  const atEnd = shown && n > 0 && step === n - 1 && !waiting;
  const current = shown?.events[step];

  return (
    <section className="stage" data-view={p.view} aria-label="The stage">
      <div className="stage-head">
        <div className="runswitch" role="radiogroup" aria-label="Which run">
          {VIEWS.map(([v, l]) => (
            <button key={v} role="radio" aria-checked={p.view === v} className={`run-${v}`} onClick={() => p.setView(v)}>
              {l}
            </button>
          ))}
        </div>
        <p className="stage-caption">
          {shown
            ? [shown.rule, shown.title, `${n} step${n === 1 ? "" : "s"}`, new Date(shown.startedAt).toLocaleTimeString()].filter(Boolean).join(" · ")
            : p.view === "compare"
              ? "The latest normal run beside the latest attack run"
              : p.moduleLabel}
        </p>
      </div>
      <div className="stage-rule" key={p.view} aria-hidden="true" />

      {p.view === "compare" ? (
        <Compare {...p} />
      ) : !shown ? (
        <Empty
          text={
            p.view === "normal"
              ? `No normal run yet in ${p.moduleLabel}. Use the controls on the left: each sign-in is recorded here, step by step.`
              : `No attack run yet in ${p.moduleLabel}. Pick an attack on the left and run it.`
          }
        />
      ) : (
        <div className="stage-body">
          <SequenceDiagram
            events={shown.events}
            current={step}
            onSelect={p.player.go}
            reduced={p.reduced}
            label={`${shown.mode === "attack" ? "Attack" : "Normal"} run, step ${step + 1} of ${n}`}
            decisive={shown.mode === "attack" && step >= decidingIndex(shown.events) ? decidingIndex(shown.events) : undefined}
          />
          {waiting && <Predict onPick={(v) => p.onPredict(shown.id, v)} />}
          {atEnd && <Verdict take={shown} />}
        </div>
      )}

      {shown && p.view !== "compare" && (
        <div className="player" aria-label="Player">
          <button onClick={p.player.back} disabled={step <= 0}>
            Back
          </button>
          <button className="primary" onClick={p.player.next} disabled={step >= limit}>
            Next
          </button>
          <button onClick={p.player.replay} disabled={n === 0}>
            Replay
          </button>
          <ol className="ticks" aria-label="Steps">
            {shown.events.map((e, i) => (
              <li key={e.id}>
                <button
                  aria-label={`Step ${i + 1}${i > limit ? ", hidden until you predict" : ""}`}
                  aria-current={i === step ? "step" : undefined}
                  className={i === step ? "on" : i > limit ? "masked" : i < step ? "seen" : ""}
                  disabled={i > limit}
                  onClick={() => p.player.go(i)}
                />
              </li>
            ))}
          </ol>
          <span className="count">
            {step + 1} / {n}
          </span>
          <button role="switch" aria-checked={p.reduced} className="switch" onClick={() => p.setReduced(!p.reduced)}>
            <span aria-hidden="true" className="knob" />
            Reduced motion
          </button>
        </div>
      )}
      <p className="sr-only" aria-live="polite">
        {current ? `Step ${step + 1} of ${n}: ${current.label}` : ""}
        {waiting ? ". Predict what the app does next." : ""}
      </p>
    </section>
  );
}

function Compare(p: Props) {
  const { normal, attack } = p;
  const attackLimit = attack ? (!p.expert && !attack.prediction ? decidingIndex(attack.events) - 1 : attack.events.length - 1) : -1;
  const attackShown = attack ? attack.events.slice(0, attackLimit + 1) : [];
  const normalMarks = normal && attack ? uniqueSteps(normal.events, attack.events) : undefined;
  const attackMarks = normal && attack ? uniqueSteps(attack.events, normal.events) : undefined;
  return (
    <div className="compare">
      <div className="compare-col" data-theme="light">
        <p className="compare-head run-normal">Normal run</p>
        {normal ? (
          <>
            <SequenceDiagram
              events={normal.events}
              current={normal.events.length - 1}
              onSelect={(i) => p.onCompareSelect("normal", i)}
              reduced
              compact
              still
              selected={p.compare.normal}
              marks={normalMarks}
              label="Normal run, every step"
            />
            <Verdict take={normal} compact />
          </>
        ) : (
          <Empty text="No normal run yet. Record one first." />
        )}
      </div>
      <div className="compare-col" data-theme="dark">
        <p className="compare-head run-attack">Attack run</p>
        {attack ? (
          <>
            <SequenceDiagram
              events={attackShown}
              current={attackShown.length - 1}
              onSelect={(i) => p.onCompareSelect("attack", i)}
              reduced
              compact
              still
              selected={p.compare.attack}
              marks={attackMarks}
              label="Attack run, every step"
            />
            {attackLimit < attack.events.length - 1 ? (
              <p className="stage-empty small">The rest is hidden until you predict the deciding step in the attack run.</p>
            ) : (
              <Verdict take={attack} compact />
            )}
          </>
        ) : (
          <Empty text="No attack run yet. Run one first." />
        )}
      </div>
    </div>
  );
}
