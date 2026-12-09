import Link from "next/link";
import { HeroRuns } from "@/components/HeroRuns";
import { Wordmark } from "@/components/Wordmark";
import styles from "./intro.module.css";

/** The introduction: what AuthScope is and why it exists, before the lab opens at /lab. */

const STEPS = [
  { n: 1, title: "Watch", text: "Run the real sign-in. Each message is drawn as it happens, with what it does and why.", art: "watch" },
  { n: 2, title: "Predict", text: "Pick an attack. Before the deciding check runs, say what you think the app will do.", art: "predict" },
  { n: 3, title: "Attack", text: "The lab turns dark and you step through the attack. One moment turns red: where the app is fooled.", art: "attack" },
  { n: 4, title: "Fix", text: "Switch the missing check on and replay the same attack. Then read the real case where it happened.", art: "fix" },
] as const;

// Check counts come from the rule IDs in packages/engine.
const MODULES = [
  { name: "Passwords", tag: "Live", text: "Stored three ways: Argon2id, unsalted SHA-256, plain text. Then leaked, guessed, stuffed and sprayed.", rules: "PW · 7 checks" },
  { name: "Authenticator app", tag: "Live", text: "Six-digit codes as RFC 6238 defines them, with replay, wrong-code limits and recovery codes.", rules: "TOTP · 5 checks" },
  { name: "SMS", tag: "Simulated carrier", text: "Texted codes over a pretend phone network: a SIM swap, a weaker fallback, send limits.", rules: "SMS · 3 checks" },
  { name: "Email and reset", tag: "Live", text: "Email codes, magic links and password reset through a real mail server. Poisoned links, links that work twice.", rules: "EMAIL · RESET · 6 checks" },
  { name: "OIDC", tag: "Live", text: "Sign in through Keycloak. State, nonce, PKCE and every check on the ID token.", rules: "OIDC · 6 checks" },
  { name: "SAML 2.0", tag: "Live", text: "The lab as a service provider, with Keycloak and a mock IdP. Signature wrapping, replay, the wrong audience.", rules: "SAML · 8 checks" },
  { name: "Passkeys", tag: "Live", text: "WebAuthn registration and sign-in with your own authenticator, checked the way a server should.", rules: "PK · 6 checks" },
  { name: "Phishing relay", tag: "Illustrated", text: "A step-by-step drawing of a real-time relay against each second factor. Nothing is sent anywhere.", rules: "uses the checks above", dark: true },
];

const CASES = [
  {
    when: "September 2024 · ruby-saml, GitLab", rule: "SAML-02",
    title: "One signed document was enough to sign in as anyone",
    text: "CVE-2024-45409: the signature check and the identity read could land on different elements. MFA at the IdP did not stop it.",
    href: "https://github.com/advisories/GHSA-jw9c-mfg7-9rx2", source: "GitHub advisory",
  },
  {
    when: "2024 · Microsoft MFA", rule: "TOTP-03",
    title: "AuthQuake: ten wrong codes per session, and no limit on sessions",
    text: "Guessing passed even odds in about 70 minutes. RFC 4226 already said lockouts must count across sessions.",
    href: "https://www.oasis.security/blog/oasis-security-research-team-discovers-microsoft-azure-mfa-bypass", source: "Oasis Security write-up",
  },
  {
    when: "January 2024 · GitLab", rule: "RESET-01",
    title: "Reset emails went to an address the attacker supplied",
    text: "CVE-2023-7028, rated 10 out of 10: a second, unverified address in the request also received the reset link.",
    href: "https://nvd.nist.gov/vuln/detail/CVE-2023-7028", source: "NVD record",
  },
];

const STACK = [
  ["Kubernetes, in kind", "The cluster, on your own machine"],
  ["Terraform and Argo CD", "Build it, then deploy everything from Git"],
  ["Envoy Gateway, cert-manager", "Routing and real TLS"],
  ["Sealed Secrets, OPA Gatekeeper", "Encrypted secrets in Git, enforced policy"],
  ["Keycloak", "The identity provider for OIDC and SAML"],
  ["PostgreSQL, Mailpit", "Accounts and sessions; a mail server you can read"],
  ["OpenTelemetry", "A trace of every sign-in"],
];

function StepArt({ art }: { art: (typeof STEPS)[number]["art"] }) {
  if (art === "watch") {
    return (
      <svg aria-hidden="true" width="140" height="56" viewBox="0 0 140 56">
        {[9, 26, 43].map((y, i) => {
          const right = i !== 1;
          const [a, b] = right ? [2.5, 129] : [126.5, 4];
          const base = right ? b - 7 : b + 7;
          return (
            <g key={y} fill="#2443B8">
              <rect x={a - 2.5} y={y - 2.5} width={5} height={5} />
              <path d={`M${a} ${y}H${base}`} stroke="#2443B8" strokeWidth={1.5} />
              <polygon points={`${base},${y - 3.5} ${b},${y} ${base},${y + 3.5}`} />
            </g>
          );
        })}
      </svg>
    );
  }
  if (art === "predict") {
    return (
      <svg aria-hidden="true" width="140" height="56" viewBox="0 0 140 56">
        <rect x={1} y={10} width={138} height={36} fill="none" stroke="#9A6200" strokeWidth={1.5} strokeDasharray="5 4" />
        <text x={70} y={33} textAnchor="middle" fill="#9A6200" fontSize={13} fontWeight={600}>?</text>
      </svg>
    );
  }
  if (art === "attack") {
    return (
      <svg aria-hidden="true" width="140" height="56" viewBox="0 0 140 56">
        <rect width={140} height={56} fill="#1A1A1A" />
        <rect x={12} y={15.5} width={5} height={5} fill="#FF5C55" />
        <path d="M17 18H62" stroke="#FF5C55" strokeWidth={1.5} />
        <polygon points="62,14.5 69,18 62,21.5" fill="#FF5C55" />
        <rect x={76} y={28} width={52} height={18} fill="#D42A24" />
        <text x={102} y={40.5} textAnchor="middle" fill="#FFFFFF" fontSize={10} fontWeight={700}>!</text>
      </svg>
    );
  }
  return (
    <svg aria-hidden="true" width="140" height="56" viewBox="0 0 140 56">
      <rect x={1} y={10} width={138} height={36} fill="#2443B8" />
      <text x={70} y={32} textAnchor="middle" fill="#FFFFFF" fontSize={10} fontWeight={700} letterSpacing={1}>■  403 REFUSED</text>
    </svg>
  );
}

export default function Intro() {
  return (
    <div className={styles.page}>
      <header className={styles.header}>
        <Link href="/" aria-label="AuthScope home" className={styles.home}><Wordmark /></Link>
        <nav aria-label="Sections" className={styles.nav}>
          <a href="#how">How it works</a>
          <a href="#modules">Modules</a>
          <a href="#cases">Real cases</a>
          <a href="#why">Why we built it</a>
        </nav>
        <Link href="/lab" className={styles.primary}>Open the lab</Link>
      </header>

      <main>
        <section className={`${styles.band} ${styles.hero}`}>
          <div className={styles.heroText}>
            <h1>Watch sign-in work. Then watch it break.</h1>
            <p className={styles.lede}>
              AuthScope is a hands-on lab for identity and access. Real sign-ins run on a small Kubernetes cluster. You step
              through every message, switch on an attack, and find the one check that would have stopped it.
            </p>
            <div className={styles.actions}>
              <Link href="/lab" className={`${styles.primary} ${styles.large}`}>Open the lab</Link>
              <a href="#how" className={styles.secondary}>How a module works</a>
            </div>
            <dl className={styles.facts}>
              <div><dt>8</dt><dd>ways to sign in, each its own module</dd></div>
              <div><dt>41</dt><dd>checks, each tied to a rule ID</dd></div>
              <div><dt>0</dt><dd>real accounts touched: it all runs on your machine</dd></div>
            </dl>
          </div>
          <HeroRuns />
        </section>

        <section id="how" className={`${styles.band} ${styles.ruled}`}>
          <h2>Every module runs the same way</h2>
          <ol className={styles.steps}>
            {STEPS.map((s) => (
              <li key={s.n}>
                <StepArt art={s.art} />
                <h3><span className={styles[`n${s.n}`]}>{s.n}</span>{s.title}</h3>
                <p>{s.text}</p>
              </li>
            ))}
          </ol>
        </section>

        <section id="modules" className={`${styles.band} ${styles.ruled}`}>
          <h2>Eight ways to sign in, and how each one breaks</h2>
          <div className={styles.modules}>
            {MODULES.map((m) => (
              <article key={m.name} className={m.dark ? styles.moduleDark : styles.module}>
                <div className={styles.moduleHead}><h3>{m.name}</h3><span>{m.tag}</span></div>
                <p>{m.text}</p>
                <code>{m.rules}</code>
              </article>
            ))}
          </div>
        </section>

        <section id="cases" className={`${styles.band} ${styles.night}`}>
          <h2>Built on what really happened</h2>
          <p className={styles.sub}>
            Each attack is pinned to the step where a real one landed, with a link to the primary source: the advisory, the CVE
            record, the researchers&apos; write-up.
          </p>
          <div className={styles.cases}>
            {CASES.map((c) => (
              <article key={c.rule}>
                <div className={styles.caseMeta}><span>{c.when}</span><code>{c.rule}</code></div>
                <h3>{c.title}</h3>
                <p>{c.text}</p>
                <a href={c.href} rel="noopener noreferrer">{c.source} ↗</a>
              </article>
            ))}
          </div>
        </section>

        <section id="why" className={`${styles.band} ${styles.why}`}>
          <div>
            <h2>Why we built it</h2>
            <p>
              Protocol documents explain how sign-in is meant to work. Breach reports explain how it failed. The two rarely
              meet, so the one check that matters is easy to read past.
            </p>
            <p>
              AuthScope puts them side by side: the real protocol running, the attack that breaks it, and the case where it
              happened. You see the exact step, the exact check, and what changes when it is switched on.
            </p>
            <p>It is open source and runs on the same kind of platform real identity systems run on, so what you learn here carries over.</p>
          </div>
          <div>
            <h2>What it runs on</h2>
            <dl className={styles.stack}>
              {STACK.map(([what, role]) => (
                <div key={what}><dt>{what}</dt><dd>{role}</dd></div>
              ))}
            </dl>
            <p className={styles.small}>Simulated: the phone network. Illustrated only: the phishing relay. Everything else really runs.</p>
          </div>
        </section>

        <section className={`${styles.band} ${styles.cta}`}>
          <div>
            <h2>Start with the normal run.</h2>
            <p>Pick any module. Watch it once, then break it.</p>
          </div>
          <Link href="/lab" className={styles.ctaButton}>Open the lab</Link>
        </section>
      </main>

      <footer className={`${styles.band} ${styles.footer}`}>
        <Wordmark size={13} />
        <span>Open source under the MIT licence. Runs locally; no real accounts involved.</span>
      </footer>
    </div>
  );
}
