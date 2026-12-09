import type { Metadata } from "next";
import Link from "next/link";
import { KeyPairDemo, SaltDemo, TransformDemo } from "@/components/method/Demos";
import { LIBRARY } from "@/components/lab/case-library";
import { SiteFooter, SiteHeader } from "@/components/SiteHeader";
import site from "../intro.module.css";
import styles from "./method.module.css";

export const metadata: Metadata = {
  title: "The method · AuthScope",
  description: "How the lab teaches, how sign-in got here, and the hashes, ciphers and key pairs underneath it.",
};

const CONTENTS = [
  ["lab", "How the lab teaches"],
  ["words", "The words you'll meet"],
  ["history", "From watchwords to passkeys"],
  ["hashing", "Hashing, encrypting, encoding"],
  ["keys", "Key pairs"],
  ["ciphers", "How encryption got here"],
  ["next", "What comes next"],
] as const;

type Source = { label: string; href: string };

const CHECKED = LIBRARY.filter((c) => !c.unchecked).length;

const PRINCIPLES: readonly { title: string; text: string; source: Source }[] = [
  {
    title: "One step at a time, at your pace",
    text: "Each press of Next shows one message and the checks it sets off. Nothing moves unless it is what you're meant to look at.",
    source: { label: "Mayer & Chandler 2001: learner-paced segments beat continuous play", href: "https://doi.org/10.1037/0022-0663.93.2.390" },
  },
  {
    title: "Say what will happen, then watch",
    text: "Before the deciding check runs, the lab asks whether the attacker gets in. A wrong guess is the one you'll remember.",
    source: { label: "Crouch et al. 2004: students who predict a demonstration learn more", href: "https://doi.org/10.1119/1.1707018" },
  },
  {
    title: "The working run first",
    text: "The normal sign-in is a worked example. The attack changes one thing, and side by side marks the step where the two runs part.",
    source: { label: "Kirschner, Sweller & Clark 2006: guidance beats pure discovery for beginners", href: "https://doi.org/10.1207/s15326985ep4102_1" },
  },
  {
    title: "Fix it yourself",
    text: "Switch the missing check on and replay the same attack. The answer is something you do, not a sentence you read.",
    source: { label: "Chi & Wylie 2014: doing and explaining beat watching", href: "https://doi.org/10.1080/00461520.2014.965823" },
  },
  {
    title: "Then the real case",
    text: "Only once the outcome is shown does the lab open the incident where it really happened, with a link to the primary source.",
    source: { label: `All ${CHECKED} cases, each checked against its source`, href: "/cases" },
  },
  {
    title: "Less help as you need less",
    text: "Expert mode skips predictions and jumps each run to its end. Help that guides a beginner slows down someone who already knows.",
    source: { label: "Kalyuga et al. 2003: the expertise reversal effect", href: "https://doi.org/10.1207/S15326985EP3801_4" },
  },
];

const WORDS: readonly [string, string][] = [
  ["Authentication", "Proving who you are. The question is “who is this?” A password, a code or a passkey answers it."],
  ["Authorization", "Deciding what you may do once that's known. OAuth 2.0 is about this: letting an app act for you without your password."],
  ["Session", "The app remembering the answer, usually in a cookie, so you don't prove who you are on every click. Steal it and you skip the sign-in."],
  ["Factor", "Something you know (a password), have (a phone, a key) or are (a fingerprint). Two different kinds make multi-factor."],
  ["Identity provider", "A service that signs you in for other apps: Keycloak in this lab, and in the wider world services like Okta, Entra ID or Google."],
  ["Service provider, relying party", "The app that accepts the identity provider's word. SAML says service provider; OpenID Connect says relying party."],
  ["Assertion, token", "The signed statement the identity provider hands over: a SAML assertion, an OpenID Connect ID token. The app's job is to check it properly."],
];

type Era = { when: string; title: string; text: string; modules?: readonly (readonly [string, string])[]; source?: Source };

const SIGN_IN: readonly Era[] = [
  {
    when: "2nd century BC",
    title: "The watchword",
    text: "Polybius describes Roman camps passing each night's watchword along the lines on a wooden tablet, and the officer checking that every tablet came back. A shared secret, given at the gate: the oldest sign-in there is.",
  },
  {
    when: "1961",
    title: "A password for a shared computer",
    text: "MIT's Compatible Time-Sharing System let many people use one machine, so each got a password. In 1962 one user printed the system's password file to get more computer time, a story told decades later by the person who did it. The passwords were stored as they were typed.",
    modules: [["passwords", "Passwords"]],
    source: { label: "IEEE Computer Society: CTSS, 1961–1973", href: "https://history.computer.org/pubs/2011-06-ctss.pdf" },
  },
  {
    when: "1979",
    title: "Keep a fingerprint, not the password",
    text: "Robert Morris and Ken Thompson described Unix storing each password through a salted, deliberately slow one-way function. Checking a password means running it again and comparing. bcrypt and Argon2 follow the same idea.",
    modules: [["passwords", "Passwords"]],
  },
  {
    when: "1988",
    title: "A server that vouches for you",
    text: "Kerberos, from MIT's Project Athena, signs you in once and hands out tickets that other services accept. Every single sign-on since works this way: one party proves who you are, and the others take its word.",
    modules: [["saml", "SAML 2.0"], ["oidc", "OIDC"]],
  },
  {
    when: "2000s",
    title: "The inbox becomes a master key",
    text: "Forgotten passwords are reset by email, and some sites drop the password for an emailed code or link. Whoever controls the inbox, or the link, controls the account.",
    modules: [["email", "Email and reset"]],
  },
  {
    when: "2005 · 2011",
    title: "Codes from a shared secret",
    text: "HOTP (RFC 4226) and then TOTP (RFC 6238) turned a secret shared by your phone and the server into six-digit codes that change with a counter or every 30 seconds. Authenticator apps put them on every phone.",
    modules: [["totp", "Authenticator app"]],
  },
  {
    when: "2005",
    title: "SAML 2.0",
    text: "An XML standard for an identity provider to sign a statement, an assertion, that a service provider trusts. It became how people sign in to work apps. Its weak point is XML itself: what was signed and what gets read can be different parts of one document.",
    modules: [["saml", "SAML 2.0"]],
  },
  {
    when: "2012 · 2014",
    title: "OAuth 2.0, then OpenID Connect",
    text: "OAuth 2.0 lets an app act for you without your password: authorization. OpenID Connect adds a signed ID token on top, so the app also learns who you are: authentication.",
    modules: [["oidc", "OIDC"]],
  },
  {
    when: "2017",
    title: "NIST rewrites the password rules",
    text: "The US digital identity guidelines dropped forced password changes and composition rules, asked services to screen new passwords against breached ones, and marked texted codes “restricted”, since a phone number can be moved to another SIM.",
    modules: [["passwords", "Passwords"], ["sms", "SMS"]],
    source: { label: "NIST SP 800-63B (2017)", href: "https://pages.nist.gov/800-63-3/sp800-63b.html" },
  },
  {
    when: "2021 –",
    title: "Relays that pass the second factor through",
    text: "Phishing kits sit between you and the real site, forwarding your password and code as you type and keeping the session cookie at the end. Codes don't stop them. Keys bound to the site's address do.",
    modules: [["relay", "Phishing relay"]],
  },
  {
    when: "2019 · 2022",
    title: "Keys that can't be phished",
    text: "WebAuthn lets a device make a key pair for each site and sign a challenge with it. The browser adds the site's address to what gets signed, so a look-alike site gets nothing it can use. In 2022 Apple, Google and Microsoft committed to passkeys: those keys, synced between your devices.",
    modules: [["passkeys", "Passkeys"]],
    source: { label: "W3C WebAuthn Level 1 (2019)", href: "https://www.w3.org/TR/2019/REC-webauthn-1-20190304/" },
  },
  {
    when: "Now",
    title: "The attack moves past the sign-in",
    text: "Once you're in, a session cookie stands in for you. Attackers who can't beat the sign-in steal the cookie instead, with info-stealing malware or a relay, or talk a help desk into resetting the account.",
    modules: [["session", "After sign-in"]],
  },
];

const CIPHERS: readonly (Era & { fell?: string })[] = [
  {
    when: "1st century BC",
    title: "Caesar's shift",
    text: "Suetonius writes that Julius Caesar wrote to friends with each letter moved three places along the alphabet. The method was the secret, and there are only as many shifts to try as there are letters.",
    fell: "In the 9th century al-Kindi described counting how often each letter appears, which breaks any cipher that swaps one letter for another.",
  },
  {
    when: "1553",
    title: "A key that changes the shift",
    text: "Giovan Battista Bellaso's cipher, later credited to Vigenère, uses a keyword to change the shift at every letter. It was thought unbreakable for three centuries.",
    fell: "Friedrich Kasiski published a general attack in 1863: repeated stretches of ciphertext give away the keyword's length.",
  },
  {
    when: "1917 · 1949",
    title: "The one-time pad",
    text: "Gilbert Vernam combined each character with a key character. With a truly random key as long as the message, used once, Claude Shannon proved in 1949 that the ciphertext reveals nothing.",
    fell: "Never by its math. When Soviet pages were reused in the 1940s, American codebreakers on the Venona project read thousands of messages.",
  },
  {
    when: "1932 – 1945",
    title: "Enigma",
    text: "A rotor machine whose settings changed daily. Polish mathematicians led by Marian Rejewski reconstructed it in 1932; Bletchley Park, with Alan Turing among others, built machines to find each day's settings.",
    fell: "Mathematics, captured key lists and operators' habits, such as messages that always began the same way.",
  },
  {
    when: "1976 · 1977",
    title: "Public keys",
    text: "Whitfield Diffie and Martin Hellman showed two strangers can agree on a secret over a line everyone hears. RSA followed with a key pair that can encrypt and sign. Britain's GCHQ had found both earlier and kept them secret until 1997.",
  },
  {
    when: "1977 · 1998",
    title: "DES, and a key too short",
    text: "The US standard cipher DES used a 56-bit key. Fine for 1977.",
    fell: "In 1998 the Electronic Frontier Foundation's $250,000 machine, Deep Crack, found a DES key in 56 hours. Keys have to outgrow computers.",
  },
  {
    when: "1985",
    title: "Elliptic curves",
    text: "Neal Koblitz and Victor Miller, separately, proposed keys built on elliptic curves: the same strength as RSA with far smaller keys. A 256-bit curve key is about as strong as a 3,072-bit RSA key. Passkeys use them.",
  },
  {
    when: "2001",
    title: "AES",
    text: "Chosen in an open, public competition: Rijndael, by Joan Daemen and Vincent Rijmen. Still the standard cipher, and what the demo above uses.",
  },
  {
    when: "2004 · 2017",
    title: "Hashes wear out too",
    text: "Fingerprints are only useful if two inputs never share one.",
    fell: "Xiaoyun Wang and colleagues showed MD5 collisions in 2004. Google and CWI Amsterdam published the first SHA-1 collision, SHAttered, in 2017: two different PDF files with the same hash.",
  },
  {
    when: "2018",
    title: "TLS 1.3",
    text: "Every connection agrees a fresh key, so a server key stolen later can't unlock traffic recorded earlier. That property is called forward secrecy.",
  },
  {
    when: "2024",
    title: "Post-quantum standards",
    text: "NIST published ML-KEM and ML-DSA, built on lattices, and SLH-DSA, built on hashes. Browsers already pair ML-KEM with an elliptic-curve exchange, so an attacker has to break both.",
    source: { label: "NIST FIPS 203: ML-KEM", href: "https://csrc.nist.gov/pubs/fips/203/final" },
  },
];

function Sources({ items }: { items: readonly Source[] }) {
  return (
    <p className={styles.sources}>
      {items.map((s, i) => (
        <span key={s.href}>
          {i > 0 && " · "}
          <a href={s.href} rel="noopener noreferrer">
            {s.label} ↗
          </a>
        </span>
      ))}
    </p>
  );
}

function Timeline({ eras, label }: { eras: readonly (Era & { fell?: string })[]; label: string }) {
  return (
    <ol className={styles.timeline} aria-label={label}>
      {eras.map((e) => (
        <li key={e.title}>
          <span className={styles.when}>{e.when}</span>
          <div>
            <h3>{e.title}</h3>
            <p>{e.text}</p>
            {e.fell && (
              <p className={styles.fell}>
                <span>How it fell</span> {e.fell}
              </p>
            )}
            {(e.modules?.length || e.source) && (
              <p className={styles.eraLinks}>
                {e.modules?.map(([id, name]) => (
                  <Link key={id} href={`/lab?module=${id}`} className={styles.moduleLink}>
                    {name} module →
                  </Link>
                ))}
                {e.source && (
                  <a href={e.source.href} rel="noopener noreferrer" className={styles.sourceLink}>
                    {e.source.label} ↗
                  </a>
                )}
              </p>
            )}
          </div>
        </li>
      ))}
    </ol>
  );
}

export default function Method() {
  return (
    <div className={site.page}>
      <SiteHeader page="method" />

      <main>
        <section className={`${site.band} ${styles.hero}`}>
          <p className={styles.eyebrow}>Before you start</p>
          <h1>The ideas under every sign-in</h1>
          <p className={styles.lede}>
            Each module in the lab is a point on a long line: from a watchword at a camp gate, to a password on a shared computer, to a key that never leaves
            your phone. This page walks that line, opens up the three tools everything on it is built from (hashes, ciphers and key pairs), and looks at what
            might come next.
          </p>
          <ol className={styles.contents}>
            {CONTENTS.map(([id, label], i) => (
              <li key={id}>
                <a href={`#${id}`}>
                  <span>{String(i + 1).padStart(2, "0")}</span>
                  {label}
                </a>
              </li>
            ))}
          </ol>
        </section>

        <div className={styles.body}>
          <section id="lab" className={styles.section}>
            <h2>How the lab teaches</h2>
            <p className={styles.intro}>
              Every module runs the same loop: watch the real sign-in, predict what an attack will do, step through it, then switch the missing check on and run
              it again. Each part of that loop is there because of what research on learning found.
            </p>
            <div className={styles.principles}>
              {PRINCIPLES.map((p, i) => (
                <article key={p.title}>
                  <span className={styles.num}>{String(i + 1).padStart(2, "0")}</span>
                  <h3>{p.title}</h3>
                  <p>{p.text}</p>
                  {p.source.href.startsWith("/") ? (
                    <Link href={p.source.href} className={styles.cite}>
                      {p.source.label} →
                    </Link>
                  ) : (
                    <a href={p.source.href} rel="noopener noreferrer" className={styles.cite}>
                      {p.source.label} ↗
                    </a>
                  )}
                </article>
              ))}
            </div>
            <p className={styles.note}>Every step also reads with motion switched off. The lab follows your system&apos;s reduced-motion setting, and the stage has its own switch.</p>
          </section>

          <section id="words" className={styles.section}>
            <h2>The words you&apos;ll meet</h2>
            <dl className={styles.words}>
              {WORDS.map(([w, d]) => (
                <div key={w}>
                  <dt>{w}</dt>
                  <dd>{d}</dd>
                </div>
              ))}
            </dl>
          </section>

          <section id="history" className={styles.section}>
            <h2>From watchwords to passkeys</h2>
            <p className={styles.intro}>
              Each new way to sign in fixed the last one&apos;s weakness and brought its own. The lab&apos;s modules follow the same order, so this is also a
              map of them.
            </p>
            <Timeline eras={SIGN_IN} label="A history of sign-in" />
          </section>

          <section id="hashing" className={styles.section}>
            <h2>Hashing, encrypting, encoding</h2>
            <p className={styles.intro}>
              Three different things that all turn text into gibberish, and are mixed up all the time. The difference is who can turn it back.
            </p>
            <div className={styles.compare}>
              <div>
                <h3>Encoding</h3>
                <p>Anyone can reverse it; there is no key. It exists so bytes survive a URL, an email or a form. Base64 is encoding, not protection.</p>
              </div>
              <div>
                <h3>Hashing</h3>
                <p>No one can reverse it. Same input, same fingerprint; change one letter and the fingerprint changes completely. Used to check a password or a file without keeping the original.</p>
              </div>
              <div>
                <h3>Encrypting</h3>
                <p>Reversible, but only with the key. Used to keep something secret while it travels or sits on a disk. Whoever holds the key reads everything.</p>
              </div>
            </div>
            <TransformDemo />
            <h3 className={styles.subhead}>Why passwords are hashed, salted and slow</h3>
            <p className={styles.para}>
              A site should never be able to read your password, only check it. Adobe encrypted its users&apos; passwords instead of hashing them, so in 2013 one
              key stood between attackers and 152 million accounts. LinkedIn hashed with fast, unsalted SHA-1, so in 2012 identical passwords had identical
              hashes. Salt makes every account its own puzzle; a slow hash makes every guess expensive.
            </p>
            <SaltDemo />
            <p className={styles.para}>
              The Passwords module stores the same account three ways (plain text, unsalted SHA-256 and Argon2id), leaks the table, and lets you watch which
              rows fall.{" "}
              <Link href="/lab?module=passwords" className={styles.moduleLink}>
                Passwords module →
              </Link>
            </p>
          </section>

          <section id="keys" className={styles.section}>
            <h2>Key pairs</h2>
            <p className={styles.intro}>
              A key pair is two keys made together, linked by mathematics so that what one does, only the other can undo or check. You keep the private key.
              The public key can be given to anyone, even printed on a billboard.
            </p>
            <div className={styles.compare}>
              <div>
                <h3>Signing</h3>
                <p>
                  The private key signs; anyone with the public key can check the signature. It proves who wrote a message and that nobody changed it. Think of a
                  seal only you can make and everyone can recognise.
                </p>
              </div>
              <div>
                <h3>Agreeing a secret</h3>
                <p>
                  Anyone can use your public key to send you something only your private key opens, or to agree a shared key with you. Like handing out open
                  padlocks that only your key unlocks. The fast symmetric cipher (AES) then does the rest.
                </p>
              </div>
              <div>
                <h3>Where you&apos;ve met them</h3>
                <p>
                  The identity provider signs every SAML assertion and ID token. Your device signs a passkey challenge. Every https site proves itself with a
                  signed certificate.
                </p>
              </div>
            </div>
            <KeyPairDemo />
            <h3 className={styles.subhead}>The catch: whose public key?</h3>
            <p className={styles.para}>
              A signature only means something if you check it with a key you already trust. An app that takes the key from the message itself will happily
              accept a signature from the attacker&apos;s own key; xml-crypto&apos;s CVE-2024-32962 did exactly that. And the strongest key is only as safe as
              the place it&apos;s kept: in the Golden SAML attacks, intruders stole an identity provider&apos;s signing key and then signed in as anyone they
              liked, with perfectly valid signatures.
            </p>
            <p className={styles.para}>
              Passkeys keep one key pair per site, inside your device. The browser adds the site&apos;s real address to what gets signed, so a signature made on a
              look-alike site is useless on the real one.{" "}
              <Link href="/lab?module=saml&attack=own-key" className={styles.moduleLink}>
                SAML-07 in the lab →
              </Link>{" "}
              <Link href="/lab?module=passkeys" className={styles.moduleLink}>
                Passkeys module →
              </Link>
            </p>
          </section>

          <section id="ciphers" className={styles.section}>
            <h2>How encryption got here</h2>
            <p className={styles.intro}>
              Two thousand years in eleven steps. Look at how each one fell: rarely to someone patiently guessing the key, almost always to new mathematics, a key
              that was too short or reused, or a key that was stolen.
            </p>
            <Timeline eras={CIPHERS} label="A history of encryption" />
          </section>

          <section id="next" className={styles.section}>
            <h2>What comes next</h2>
            <p className={styles.intro}>Some of this is settled, and some of it is a bet. Each part says which.</p>

            <article className={styles.future}>
              <p className={styles.tag}>Settled: the threat is real, the date isn&apos;t</p>
              <h3>Quantum computers and today&apos;s key pairs</h3>
              <p>
                Shor&apos;s algorithm (1994) would let a large enough quantum computer break RSA and elliptic-curve keys, the key pairs behind https, SAML,
                OpenID Connect and passkeys today. Symmetric ciphers fare better: Grover&apos;s algorithm only halves a key&apos;s strength, so AES-256 stays
                safe.
              </p>
              <p>
                How far off? In 2025 Craig Gidney of Google estimated that a 2,048-bit RSA key could be broken in under a week with fewer than a million noisy
                qubits. That was a twentyfold drop from a 2019 estimate. At the time, machines with the error rates needed had on the order of a hundred to a thousand qubits.
                Traffic recorded today could be read later, so key agreement is moving first. NIST&apos;s transition plan deprecates quantum-vulnerable public-key
                algorithms after 2030 and disallows them after 2035.
              </p>
              <p>
                For sign-in, post-quantum signatures are bigger. An ML-DSA-44 signature is 2,420 bytes; an elliptic-curve signature is 64. Every assertion,
                token and passkey response will grow.
              </p>
              <Sources items={[{ label: "Gidney 2025", href: "https://arxiv.org/abs/2505.15917" }, { label: "NIST FIPS 204: ML-DSA", href: "https://csrc.nist.gov/pubs/fips/204/final" }]} />
            </article>

            <article className={styles.future}>
              <p className={styles.tag}>Open: watch this space</p>
              <h3>Could AI crack the lattices?</h3>
              <p>
                Not so far, and the most capable attempt yet says so itself. Machine-learning attacks such as Meta&apos;s SALSA series (2022–2023) trained
                models to recover lattice secrets, but only for small or sparse secrets, not the parameters NIST standardised.
              </p>
              <p>
                On 30 November 2026 Anthropic released four papers whose results, it says, were discovered by an internal research model of Claude, with the main
                statements formally checked in the Lean proof language. One gives a quantum algorithm for module-LWE, the problem under ML-KEM and ML-DSA. Its own
                summary: the results are asymptotic, and the algorithms are not practical for the ML-KEM and ML-DSA parameter sets. The team that designed
                those standards called the attack far less efficient than the best classical ones, with its long-term impact unclear. When this page was written,
                the papers had not been through peer review.
              </p>
              <p>
                History says mathematics moves in jumps, in both directions. SIKE, a post-quantum candidate, fell in 2022 to new mathematics on one ordinary
                processor core. In April 2024 a claimed quantum attack on lattices was withdrawn within about a week, after a bug was found. That is why browsers pair
                ML-KEM with an older exchange (an attacker has to break both), and why systems are built to swap algorithms without being rebuilt.
              </p>
              <Sources
                items={[
                  { label: "Anthropic's lattice papers", href: "https://github.com/anthropics/formal-math/blob/main/lattices/README.md" },
                  { label: "CRYSTALS team's response", href: "https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/No-cfdfij_M" },
                  { label: "SALSA VERDE", href: "https://arxiv.org/abs/2306.11641" },
                  { label: "The SIKE break", href: "https://eprint.iacr.org/2022/975" },
                ]}
              />
            </article>

            <article className={`${styles.future} ${styles.thought}`}>
              <p className={styles.tag}>A thought experiment</p>
              <h3>A key pair made from your genome?</h3>
              <p>
                The idea: derive a key from your DNA, something so complex it would take forever to crack. Part of it holds up. Keys can be derived from a body:
                fuzzy extractors (Dodis, Reyzin and Smith, 2004) turn noisy readings, like two slightly different fingerprint scans, into the same key every
                time. But as a key, a genome fails on four counts.
              </p>
              <ol className={styles.counts}>
                <li>
                  <strong>Complexity isn&apos;t the problem.</strong> A random 256-bit key already has a 78-digit number of possibilities; guessing it would
                  outlast the universe. Keys fall to new mathematics, bugs and theft, never to patient guessing.
                </li>
                <li>
                  <strong>It isn&apos;t secret.</strong> You leave DNA on every cup and keyboard. A key anyone can collect from your bin is a username.
                </li>
                <li>
                  <strong>It isn&apos;t only yours.</strong> Relatives share much of it. In 2018 investigators identified the Golden State Killer through
                  relatives who had uploaded their DNA to a genealogy site. Credential stuffing at 23andMe exposed data on 6.9 million people through a feature
                  that links relatives.
                </li>
                <li>
                  <strong>It can&apos;t be changed.</strong> A leaked password is reset; a leaked genome stays leaked, for life. Identical twins share one.
                </li>
              </ol>
              <p>
                AI makes copying what you are easier, not harder. In 2023 a reporter used an AI clone of their own voice, plus their date of birth, to get into
                their own bank account through its voice check.
              </p>
              <p>
                What the idea gets right is where sign-in is going: a body that unlocks a key, rather than a body that is the key. A passkey&apos;s private key is
                random and stays in your device; your face or fingerprint only tells the device you&apos;re there. The site never sees either.
              </p>
              <Sources
                items={[
                  { label: "Fuzzy extractors", href: "https://eprint.iacr.org/2003/235" },
                  { label: "ICO on 23andMe", href: "https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2025/06/23andme-fined-for-failing-to-protect-uk-users-genetic-data/" },
                  { label: "Vice: the cloned voice", href: "https://www.vice.com/en/article/how-i-broke-into-a-bank-account-with-an-ai-generated-voice/" },
                ]}
              />
            </article>

            <article className={styles.future}>
              <p className={styles.tag}>Under way</p>
              <h3>What is actually arriving</h3>
              <ul className={styles.arriving}>
                <li>
                  <strong>Passkeys by default, passwords as a fallback.</strong> Attackers move to what&apos;s left: account recovery, help desks, and downgrades to
                  texted codes or passwords.
                </li>
                <li>
                  <strong>Sessions tied to a device.</strong> Chrome&apos;s Device Bound Session Credentials tie a session to a key on your machine, so a stolen
                  cookie stops working elsewhere.
                </li>
                <li>
                  <strong>Credentials in a wallet.</strong> Mobile driving licences (ISO/IEC 18013-5) and the EU&apos;s digital identity wallets: signed by an
                  issuer, shown from your phone, sharing only what&apos;s asked, like “over 18” without the birth date.
                </li>
                <li>
                  <strong>Identity checks that a deepfake can&apos;t pass.</strong> When a face or a voice on a call can be generated, help desks need proof a
                  model can&apos;t copy: a key.
                </li>
              </ul>
            </article>
          </section>
        </div>

        <section className={`${site.band} ${site.cta}`}>
          <div>
            <h2>Start where the history starts.</h2>
            <p>Passwords: stored three ways, leaked, then guessed. Or pick any module.</p>
          </div>
          <Link href="/lab?module=passwords" className={site.ctaButton}>
            Open the Passwords module
          </Link>
        </section>
      </main>

      <SiteFooter />
    </div>
  );
}
