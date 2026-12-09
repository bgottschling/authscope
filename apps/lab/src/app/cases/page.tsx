import type { Metadata } from "next";
import Link from "next/link";
import { LIBRARY, segments, type LibraryCase } from "@/components/lab/case-library";
import { MODULES } from "@/components/lab/modules";
import { SAML_ATTACKS } from "@/components/lab/saml-content";
import { SiteFooter, SiteHeader } from "@/components/SiteHeader";
import site from "../intro.module.css";
import styles from "./cases.module.css";

export const metadata: Metadata = {
  title: "Real cases · AuthScope",
  description: "Real incidents behind every attack in the lab, each checked against its primary source and tied to the check that would have stopped it.",
};

const SHOWN = LIBRARY.filter((c) => !c.unchecked);
const HELD = LIBRARY.length - SHOWN.length;

const ORDER = ["passwords", "totp", "sms", "email", "oidc", "saml", "passkeys", "relay"] as const;

const INTRO: Record<(typeof ORDER)[number], string> = {
  passwords: "Stored in plain text, encrypted instead of hashed, hashed too fast; then guessed, stuffed and sprayed. Regulators now fine the storage itself.",
  totp: "Codes that could be guessed because the limit counted per session, not per account, and secrets kept where they could be read.",
  sms: "Numbers moved to an attacker's SIM, and texted codes kept as a fallback that undid a stronger factor.",
  email: "Reset links sent wherever the request said, and links and codes that kept working after they should have stopped.",
  oidc: "Rarely a broken protocol. Usually an app that trusted a key, an email address or a token it shouldn't have.",
  saml: "The gap between what was signed and what the service provider reads, found again and again since 2012.",
  passkeys: "Where binding to the site's address held, and the side doors around it: fallbacks, recovery and implementation bugs.",
  relay: "Real-time relays that pass the password and code through and keep the session cookie. The lab shows these as an illustration; where security keys were in use, they failed.",
};

const SAML_ATTACK_FOR = Object.fromEntries(SAML_ATTACKS.map((a) => [a.rule, a.id]));

function ruleHref(module: string, rule: string) {
  const attack = module === "saml" ? SAML_ATTACK_FOR[rule] : undefined;
  return attack ? `/lab?module=saml&attack=${attack}` : `/lab?module=${module}`;
}

function CaseRow({ c }: { c: LibraryCase }) {
  return (
    <li className={styles.case}>
      <span className={styles.when}>{c.when}</span>
      <div className={styles.what}>
        <h3>{c.name}</h3>
        <p>
          {segments(c.text).map(({ part, code }, i) => (code ? <code key={i}>{part}</code> : part))}
        </p>
      </div>
      <div className={styles.side}>
        <div className={styles.rules}>
          {c.rules.length ? (
            c.rules.map((r) => (
              <Link key={r} href={ruleHref(c.module, r)} className={styles.rule} title={`Open ${r} in the lab`}>
                {r}
              </Link>
            ))
          ) : (
            <span className={styles.norule}>No lab rule yet</span>
          )}
        </div>
        <ul className={styles.sources} aria-label="Sources">
          {c.sources.map((s) => (
            <li key={s.href}>
              <a href={s.href} rel="noopener noreferrer">
                {s.label} ↗
              </a>
            </li>
          ))}
        </ul>
      </div>
    </li>
  );
}

export default function Cases() {
  const modules = ORDER.map((id) => ({
    id,
    label: MODULES.find((m) => m.id === id)?.label ?? id,
    cases: SHOWN.filter((c) => c.module === id),
  }));

  return (
    <div className={site.page}>
      <SiteHeader page="cases" />

      <main>
        <section className={`${site.band} ${styles.hero}`}>
          <p className={styles.eyebrow}>Real cases</p>
          <h1>Every attack in the lab has happened.</h1>
          <p className={styles.lede}>
            {SHOWN.length} incidents, each checked against its primary source: a company&apos;s statement, a regulator&apos;s order, a CVE record, an advisory
            or the researchers&apos; own write-up. Each is tied to the lab rule whose check would have stopped it.
          </p>
          <div className={styles.pattern}>
            <h2>The pattern</h2>
            <p>
              Most of these aren&apos;t a missing check. They&apos;re a check that exists and runs on the wrong thing: per session instead of per account, per
              address instead of per user, on a key nobody tied to its issuer, or on one reading of a document while the identity comes from another.
            </p>
          </div>
          <nav aria-label="Modules" className={styles.index}>
            {modules.map((m) => (
              <a key={m.id} href={`#${m.id}`}>
                {m.label} <span>{m.cases.length}</span>
              </a>
            ))}
          </nav>
        </section>

        <div className={styles.body}>
          {modules.map((m) => (
            <section key={m.id} id={m.id} className={styles.module} aria-labelledby={`h-${m.id}`}>
              <header className={styles.moduleHead}>
                <h2 id={`h-${m.id}`}>{m.label}</h2>
                <p>{INTRO[m.id]}</p>
                <Link href={`/lab?module=${m.id}`} className={styles.open}>
                  Open the module →
                </Link>
              </header>
              <ol className={styles.list}>
                {m.cases.map((c) => (
                  <CaseRow key={`${c.name}-${c.when}`} c={c} />
                ))}
              </ol>
            </section>
          ))}
          <p className={styles.footnote}>
            {HELD > 0 && (
              <>
                {HELD} more cases, about texted codes, are waiting for someone to open their primary sources by hand before they&apos;re shown.{" "}
              </>
            )}
            Rule IDs match the checks in the lab&apos;s engine; select one to open its module. Where a case names no attacker, neither does this page.
          </p>
        </div>
      </main>

      <SiteFooter />
    </div>
  );
}
