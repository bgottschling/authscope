import styles from "@/app/intro.module.css";

/**
 * The introduction's picture: one SAML sign-in drawn twice, side by side.
 * Daylight is the normal run; after dark, one edit at step 5 decides who gets in.
 */
type Kind = "flow" | "move" | "pass";
type Row =
  | { a: number; b: number; y: number; k: Kind; label?: string; width?: number }
  | { box: true; x: number; y: number; w: number; k: Kind; text: string };

const LANES = [60, 180, 300];

const NORMAL: Row[] = [
  { a: 60, b: 180, y: 86, k: "flow", label: "start sign-in" },
  { a: 180, b: 60, y: 124, k: "flow", label: "AuthnRequest" },
  { a: 60, b: 300, y: 162, k: "flow", label: "sign in as alice" },
  { a: 300, b: 60, y: 200, k: "flow", label: "signed response · _a1" },
  { box: true, x: 12, y: 220, w: 150, k: "flow", text: "untouched · 1 assertion" },
  { a: 60, b: 180, y: 278, k: "flow", label: "POST · 1 assertion" },
  { box: true, x: 130, y: 298, w: 210, k: "pass", text: "✓ reads _a1, the signed one" },
  { a: 180, b: 60, y: 350, k: "flow" },
];

const ATTACK: Row[] = [
  { a: 60, b: 180, y: 86, k: "move", label: "start sign-in" },
  { a: 180, b: 60, y: 124, k: "flow", label: "AuthnRequest" },
  { a: 60, b: 300, y: 162, k: "move", label: "sign in as mallory" },
  { a: 300, b: 60, y: 200, k: "flow", label: "signed response · _a1" },
  { box: true, x: 12, y: 220, w: 150, k: "move", text: "edited · _evil says admin" },
  { a: 60, b: 180, y: 278, k: "move", label: "POST · 2 assertions" },
  { box: true, x: 130, y: 298, w: 210, k: "pass", text: "reads the first: _evil" },
  { a: 180, b: 60, y: 350, k: "move", width: 2 },
];

const THEME = {
  normal: { bg: "#F5F7FB", head: "#FFFFFF", headLine: "#C3CAD6", ink: "#0B1020", label: "#3D4659", lane: "#C3CAD6", flow: "#2443B8", move: "#2443B8", pass: "#5E677A", first: "#C3CAD6" },
  attack: { bg: "#141414", head: "#1F1F1F", headLine: "#474747", ink: "#F2F2F2", label: "#C4C4C4", lane: "#474747", flow: "#C4C4C4", move: "#FF5C55", pass: "#C4C4C4", first: "#FF5C55" },
};

function Run({ run }: { run: "normal" | "attack" }) {
  const t = THEME[run];
  const rows = run === "normal" ? NORMAL : ATTACK;
  const heads = [run === "normal" ? "BROWSER" : "ATTACKER", "APP", "IDP"];
  const label =
    run === "normal"
      ? "Normal run: alice signs in at the IdP, the response reaches the app untouched, and the app signs in alice"
      : "Attack run: mallory signs in with their own account, adds an unsigned admin assertion, and the app signs in admin";
  return (
    <svg role="img" aria-label={label} viewBox="0 0 360 420" className={styles.runSvg}>
      <path d={LANES.map((x) => `M${x} 50V360`).join("")} fill="none" stroke={t.lane} />
      {heads.map((h, i) => (
        <g key={h}>
          <rect x={10 + i * 120} y={20} width={100} height={30} fill={t.head} stroke={i === 0 ? t.first : t.headLine} />
          <text x={LANES[i]} y={38.5} textAnchor="middle" className={styles.svgHead} fill={t.ink}>{h}</text>
        </g>
      ))}
      {rows.map((r, i) => {
        const c = t[r.k];
        if ("box" in r) {
          return (
            <g key={i}>
              <rect x={r.x} y={r.y} width={r.w} height={26} fill={t.bg} stroke={c} />
              <text x={r.x + r.w / 2} y={r.y + 16.5} textAnchor="middle" className={styles.svgBox} fill={t.ink}>{r.text}</text>
            </g>
          );
        }
        const right = r.b > r.a;
        const base = right ? r.b - 7 : r.b + 7;
        return (
          <g key={i}>
            <rect x={r.a - 2.5} y={r.y - 2.5} width={5} height={5} fill={c} />
            <path d={`M${right ? r.a + 2.5 : r.a - 2.5} ${r.y}H${base}`} stroke={c} strokeWidth={r.width ?? 1.5} />
            <polygon points={`${base},${r.y - 3.5} ${r.b},${r.y} ${base},${r.y + 3.5}`} fill={c} />
            {r.label && (
              <text x={(r.a + r.b) / 2} y={r.y - 7} textAnchor="middle" className={styles.svgLabel} fill={t.label} stroke={t.bg}>{r.label}</text>
            )}
          </g>
        );
      })}
      {run === "normal" ? (
        <g>
          <rect x={20} y={370} width={320} height={34} fill="#FFFFFF" stroke="#2443B8" strokeWidth={1.5} />
          <text x={180} y={391} textAnchor="middle" className={styles.svgVerdict} fill="#2443B8">SIGNED IN AS ALICE</text>
        </g>
      ) : (
        <g>
          <rect x={20} y={370} width={320} height={34} fill="#D42A24" />
          <text x={180} y={391} textAnchor="middle" className={styles.svgVerdict} fill="#FFFFFF">SIGNED IN AS ADMIN</text>
        </g>
      )}
    </svg>
  );
}

export function HeroRuns() {
  return (
    <figure className={styles.figure}>
      <div className={styles.runs}>
        <div className={styles.runNormal}>
          <div className={styles.runLabel}>Normal run</div>
          <Run run="normal" />
        </div>
        <div className={styles.runAttack}>
          <div className={styles.runLabel}>Attack run</div>
          <Run run="attack" />
        </div>
      </div>
      <figcaption>The same SAML sign-in, twice. The signature check passes both times; one edit at step 5 decides who gets in.</figcaption>
    </figure>
  );
}
