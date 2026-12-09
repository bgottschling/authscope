"use client";

// Three small demos for the method page. Everything runs in this browser with Web Crypto:
// nothing is sent anywhere, and no key leaves the page.

import { useEffect, useRef, useState } from "react";
import styles from "@/app/method/method.module.css";

const utf8 = new TextEncoder();
const bytes = (b: ArrayBuffer | Uint8Array) => (b instanceof Uint8Array ? b : new Uint8Array(b));
const hex = (b: ArrayBuffer | Uint8Array) => [...bytes(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const base64 = (b: ArrayBuffer | Uint8Array) => btoa(String.fromCharCode(...bytes(b)));
const fromBase64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const sha256 = async (s: string) => hex(await crypto.subtle.digest("SHA-256", utf8.encode(s)));
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

function bitsChanged(a: string, b: string) {
  let n = 0;
  for (let i = 0; i < Math.min(a.length, b.length); i += 2) {
    let x = parseInt(a.slice(i, i + 2), 16) ^ parseInt(b.slice(i, i + 2), 16);
    while (x) {
      n += x & 1;
      x >>= 1;
    }
  }
  return n;
}

function useWebCrypto() {
  const [ok, setOk] = useState<boolean>();
  useEffect(() => setOk(Boolean(globalThis.crypto?.subtle)), []);
  return ok;
}

function NoCrypto() {
  return <p className={styles.demoNote}>This demo needs Web Crypto, which browsers offer only on secure pages (https, or localhost).</p>;
}

/* ---------- One sentence, three ways: encode, hash, encrypt ---------- */

type Reveal = { tone: "ok" | "no" | "fail"; text: string };

export function TransformDemo() {
  const ok = useWebCrypto();
  const [text, setText] = useState("Sign in as alice");
  const [out, setOut] = useState<{ encoded: string; hash: string; sealed: string }>();
  const [changed, setChanged] = useState<number>();
  const [reveal, setReveal] = useState<Partial<Record<"encoded" | "hash" | "sealed", Reveal>>>({});
  const key = useRef<CryptoKey>(undefined);
  const lastHash = useRef<string>(undefined);

  useEffect(() => {
    if (!ok) return;
    let live = true;
    (async () => {
      key.current ??= await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
      const iv = random(12);
      const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key.current, utf8.encode(text)));
      const hash = await sha256(text);
      if (!live) return;
      setChanged(lastHash.current && lastHash.current !== hash ? bitsChanged(lastHash.current, hash) : undefined);
      lastHash.current = hash;
      setOut({ encoded: base64(utf8.encode(text)), hash, sealed: base64(new Uint8Array([...iv, ...sealed])) });
      setReveal({});
    })();
    return () => {
      live = false;
    };
  }, [ok, text]);

  if (ok === false) return <NoCrypto />;

  const decode = () => {
    if (!out) return;
    setReveal((r) => ({ ...r, encoded: { tone: "ok", text: `“${new TextDecoder().decode(fromBase64(out.encoded))}”: no key needed. Anyone can.` } }));
  };
  const unhash = () =>
    setReveal((r) => ({ ...r, hash: { tone: "no", text: "There is no way back. Someone holding only this can guess inputs, hash each one and compare." } }));
  const decrypt = async (right: boolean) => {
    if (!out) return;
    const all = fromBase64(out.sealed);
    const k = right ? key.current! : await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    try {
      const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: all.slice(0, 12) }, k, all.slice(12));
      setReveal((r) => ({ ...r, sealed: { tone: "ok", text: `“${new TextDecoder().decode(plain)}”, with the key that sealed it.` } }));
    } catch {
      setReveal((r) => ({ ...r, sealed: { tone: "fail", text: "Refused: wrong key. AES-GCM also refuses if a single bit of the sealed text was changed." } }));
    }
  };

  const columns = [
    {
      id: "encoded" as const,
      title: "Encoded",
      what: "Base64. Rewrites bytes as letters so they survive a URL or a form. Not a secret: a SAML response travels like this.",
      value: out?.encoded,
      actions: [{ label: "Decode it", run: decode }],
    },
    {
      id: "hash" as const,
      title: "Hashed",
      what: "SHA-256. A fixed-size fingerprint: the same input always gives the same 64 hex digits.",
      value: out?.hash,
      actions: [{ label: "Reverse it", run: unhash }],
      foot: changed !== undefined ? `${changed} of 256 bits changed since the last version` : "Change one letter and watch every digit move.",
    },
    {
      id: "sealed" as const,
      title: "Encrypted",
      what: "AES-256-GCM, with a key made in this page. Reversible, but only by whoever holds the key.",
      value: out?.sealed,
      actions: [
        { label: "Decrypt with the key", run: () => void decrypt(true) },
        { label: "Try another key", run: () => void decrypt(false) },
      ],
    },
  ];

  return (
    <div className={styles.demo}>
      <label className={styles.demoInput}>
        <span>Type anything</span>
        <input value={text} onChange={(e) => setText(e.target.value)} maxLength={120} spellCheck={false} />
      </label>
      <div className={styles.threeWays}>
        {columns.map((c) => (
          <section key={c.id} aria-labelledby={`tw-${c.id}`}>
            <h4 id={`tw-${c.id}`}>{c.title}</h4>
            <p>{c.what}</p>
            <output className={styles.mono} aria-live="polite">{c.value ?? "…"}</output>
            {c.foot && <p className={styles.foot}>{c.foot}</p>}
            <div className={styles.demoActions}>
              {c.actions.map((a) => (
                <button key={a.label} onClick={a.run} className={styles.demoButton}>
                  {a.label}
                </button>
              ))}
            </div>
            {reveal[c.id] && (
              <p className={styles.reveal} data-tone={reveal[c.id]!.tone} role="status">
                {reveal[c.id]!.text}
              </p>
            )}
          </section>
        ))}
      </div>
    </div>
  );
}

/* ---------- Salt and slow hashing ---------- */

const ROUNDS = 600_000;

export function SaltDemo() {
  const ok = useWebCrypto();
  const [password, setPassword] = useState("summer2024");
  const [rows, setRows] = useState<{ plain: [string, string]; salted: [string, string]; salts: [string, string] }>();
  const [timing, setTiming] = useState<{ fast: number; slow: number }>();
  const [timingBusy, setTimingBusy] = useState(false);

  useEffect(() => {
    if (!ok) return;
    let live = true;
    (async () => {
      const salts = [hex(random(8)), hex(random(8))] as [string, string];
      const plain = await sha256(password);
      const salted = (await Promise.all(salts.map((s) => sha256(s + password)))) as [string, string];
      if (live) setRows({ plain: [plain, plain], salted, salts });
    })();
    return () => {
      live = false;
    };
  }, [ok, password]);

  if (ok === false) return <NoCrypto />;

  const time = async () => {
    setTimingBusy(true);
    const t0 = performance.now();
    for (let i = 0; i < 2000; i++) await crypto.subtle.digest("SHA-256", utf8.encode(password + i));
    const fast = (performance.now() - t0) / 2000;
    const base = await crypto.subtle.importKey("raw", utf8.encode(password), "PBKDF2", false, ["deriveBits"]);
    const t1 = performance.now();
    await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: random(16), iterations: ROUNDS }, base, 256);
    setTiming({ fast, slow: performance.now() - t1 });
    setTimingBusy(false);
  };

  const short = (h: string) => `${h.slice(0, 20)}…`;
  const per = timing ? Math.round(timing.slow / timing.fast) : 0;

  return (
    <div className={styles.demo}>
      <label className={styles.demoInput}>
        <span>alice and bob both pick</span>
        <input value={password} onChange={(e) => setPassword(e.target.value)} maxLength={64} spellCheck={false} />
      </label>
      <table className={styles.saltTable}>
        <thead>
          <tr>
            <th scope="col">Stored as</th>
            <th scope="col">alice</th>
            <th scope="col">bob</th>
            <th scope="col">What an attacker learns</th>
          </tr>
        </thead>
        <tbody>
          <tr data-tone="fail">
            <th scope="row">SHA-256, no salt</th>
            <td className={styles.mono}>{rows ? short(rows.plain[0]) : "…"}</td>
            <td className={styles.mono}>{rows ? short(rows.plain[1]) : "…"}</td>
            <td>Identical rows. Crack one and every account with that password is cracked, and a table computed once works on every site that did this. LinkedIn&apos;s 2012 hashes were like this.</td>
          </tr>
          <tr>
            <th scope="row">SHA-256 with a random salt each</th>
            <td className={styles.mono}>{rows ? short(rows.salted[0]) : "…"}</td>
            <td className={styles.mono}>{rows ? short(rows.salted[1]) : "…"}</td>
            <td>Different rows, so every account has to be guessed on its own. But each guess is still very fast.</td>
          </tr>
        </tbody>
      </table>
      <div className={styles.timing}>
        <button onClick={() => void time()} disabled={timingBusy} className={styles.demoButton}>
          {timingBusy ? "Timing…" : "Time a fast hash against a slow one"}
        </button>
        {timing && (
          <p role="status">
            On this device one SHA-256 takes about <strong>{timing.fast < 0.01 ? timing.fast.toFixed(4) : timing.fast.toFixed(3)} ms</strong>. PBKDF2 with{" "}
            {ROUNDS.toLocaleString("en-US")} rounds takes <strong>{Math.round(timing.slow)} ms</strong>: each guess costs an attacker about{" "}
            {per.toLocaleString("en-US")} times more. The lab&apos;s Passwords module uses Argon2id, which also needs memory for every guess, so graphics cards
            can&apos;t run thousands at once.
          </p>
        )}
      </div>
    </div>
  );
}

/* ---------- Key pairs: sign, check, and whose key ---------- */

type Signer = "you" | "mallory";
type Pair = { pub: CryptoKey; priv: CryptoKey; x: string };
const ECDSA = { name: "ECDSA", namedCurve: "P-256" } as const;
const SIGN = { name: "ECDSA", hash: "SHA-256" } as const;

async function makePair(): Promise<Pair> {
  // Not extractable: this page can sign with the private key but can never read it, as with a passkey.
  const k = await crypto.subtle.generateKey(ECDSA, false, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", k.publicKey);
  return { pub: k.publicKey, priv: k.privateKey, x: jwk.x ?? "" };
}

export function KeyPairDemo() {
  const ok = useWebCrypto();
  const [pairs, setPairs] = useState<Record<Signer, Pair>>();
  const [message, setMessage] = useState("alice signs in to authscope.localtest.me · challenge 7f3a91");
  const [signed, setSigned] = useState<{ by: Signer; sig: ArrayBuffer }>();
  const [checkWith, setCheckWith] = useState<"yours" | "sent">("yours");
  const [valid, setValid] = useState<boolean>();

  useEffect(() => {
    if (!ok) return;
    void Promise.all([makePair(), makePair()]).then(([you, mallory]) => setPairs({ you, mallory }));
  }, [ok]);

  useEffect(() => {
    if (!pairs || !signed) return setValid(undefined);
    let live = true;
    const key = checkWith === "yours" ? pairs.you.pub : pairs[signed.by].pub;
    void crypto.subtle.verify(SIGN, key, signed.sig, utf8.encode(message)).then((v) => live && setValid(v));
    return () => {
      live = false;
    };
  }, [pairs, signed, message, checkWith]);

  if (ok === false) return <NoCrypto />;

  const sign = async (by: Signer) => {
    if (!pairs) return;
    setSigned({ by, sig: await crypto.subtle.sign(SIGN, pairs[by].priv, utf8.encode(message)) });
  };

  let verdict = "Sign the message first.";
  let tone: Reveal["tone"] | undefined;
  if (signed && valid !== undefined) {
    if (valid && signed.by === "you") [verdict, tone] = ["Valid: your key signed exactly this message.", "ok"];
    else if (valid) [verdict, tone] = ["Valid, and that's the problem: Mallory signed it with Mallory's own key, and the checker used the key that came with the message. This is SAML-07 in the lab.", "fail"];
    else if (checkWith === "yours" && signed.by === "mallory") [verdict, tone] = ["Refused: this wasn't signed by the key you trust. Right answer.", "no"];
    else [verdict, tone] = ["Refused: the message changed after it was signed.", "no"];
  }

  return (
    <div className={styles.demo}>
      <div className={styles.keys}>
        {(["you", "mallory"] as const).map((who) => (
          <section key={who} data-who={who}>
            <h4>{who === "you" ? "Your key pair" : "Mallory's key pair"}</h4>
            <dl>
              <div>
                <dt>Public key</dt>
                <dd className={styles.mono}>{pairs ? `${pairs[who].x.slice(0, 22)}…` : "making…"}</dd>
              </div>
              <div>
                <dt>Private key</dt>
                <dd>Stays inside the browser. This page can sign with it but can&apos;t read it.</dd>
              </div>
            </dl>
            <button className={styles.demoButton} disabled={!pairs} onClick={() => void sign(who)}>
              Sign as {who === "you" ? "you" : "Mallory"}
            </button>
          </section>
        ))}
      </div>
      <label className={styles.demoInput}>
        <span>The message (edit it after signing)</span>
        <input value={message} onChange={(e) => setMessage(e.target.value)} maxLength={120} spellCheck={false} />
      </label>
      <div className={styles.checker}>
        <div>
          <span className={styles.label}>Signature</span>
          <output className={styles.mono}>{signed ? `${base64(signed.sig).slice(0, 44)}… (${signed.sig.byteLength} bytes, by ${signed.by === "you" ? "you" : "Mallory"})` : "none yet"}</output>
        </div>
        <fieldset>
          <legend className={styles.label}>Check it with</legend>
          <label>
            <input type="radio" name="check-with" checked={checkWith === "yours"} onChange={() => setCheckWith("yours")} /> your public key, known in advance
          </label>
          <label>
            <input type="radio" name="check-with" checked={checkWith === "sent"} onChange={() => setCheckWith("sent")} /> whatever key arrives with the message
          </label>
        </fieldset>
        <p className={styles.reveal} data-tone={tone} role="status">
          {verdict}
        </p>
      </div>
    </div>
  );
}
