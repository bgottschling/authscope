// Email for the lab: a small SMTP client that keeps the conversation (so the
// diagram can show what a server says to a mail server), per-run addresses,
// and each run's inbox, read from Mailpit's API.
//
// Mail goes only to the configured Mailpit, which delivers nothing. Every
// address is <name>@<tag>.inbox.test, where the tag comes from the run ID:
// .test is reserved (RFC 2606), so nothing could be delivered anyway, and a
// run sees only its own messages.

import { createHash, randomBytes } from "node:crypto";
import net from "node:net";
import { config } from "./config";

/** The run's mail domain: 10 hex characters of SHA-256(run ID), so the run ID itself never appears. */
export const inboxDomain = (runId: string) => `${createHash("sha256").update(runId).digest("hex").slice(0, 10)}.inbox.test`;

export const addressOf = (runId: string, username: string) => `${username.toLowerCase()}@${inboxDomain(runId)}`;

/** A username, from either a username or one of this run's addresses. Undefined for any other address. */
export function usernameFrom(runId: string, input: unknown): string | undefined {
  if (typeof input !== "string") return undefined;
  const v = input.trim();
  if (!v.includes("@")) return v;
  const [local, domain] = v.split("@");
  return domain?.toLowerCase() === inboxDomain(runId) && local ? local : undefined;
}

export interface Sent {
  /** The SMTP conversation, C: for the lab, S: for the mail server. */
  transcript: string[];
  ms: number;
  messageId: string;
}

const encodeHeader = (s: string) => (/^[\x20-\x7e]*$/.test(s) ? s : `=?UTF-8?B?${Buffer.from(s).toString("base64")}?=`);

/** Sends one plain-text message over SMTP and returns the conversation. */
export function sendMail(m: { to: string; subject: string; text: string }): Promise<Sent> {
  const started = performance.now();
  const messageId = `<${randomBytes(12).toString("hex")}@authscope.test>`;
  const transcript: string[] = [];
  const from = config.mail.from.match(/<(.+)>/)![1]!;

  return new Promise<Sent>((resolve, reject) => {
    const sock = net.createConnection({ host: config.mail.smtpHost, port: config.mail.smtpPort });
    sock.setEncoding("utf8");
    sock.setTimeout(5000, () => sock.destroy(new Error("SMTP timed out")));
    let buf = "";
    const replies: string[] = [];
    const waiters: ((r: string) => void)[] = [];
    sock.on("data", (d: string) => {
      buf += d;
      // A reply is done at its last line: three digits and a space.
      for (let m = buf.match(/^(?:\d{3}-[^\r\n]*\r\n)*\d{3} [^\r\n]*\r\n/); m; m = buf.match(/^(?:\d{3}-[^\r\n]*\r\n)*\d{3} [^\r\n]*\r\n/)) {
        buf = buf.slice(m[0].length);
        const w = waiters.shift();
        if (w) w(m[0]);
        else replies.push(m[0]);
      }
    });
    sock.on("error", reject);

    const read = () => (replies.length ? Promise.resolve(replies.shift()!) : new Promise<string>((r) => waiters.push(r)));
    const expectCode = async (code: string) => {
      const r = await read();
      const lines = r.trim().split("\r\n");
      transcript.push(`S: ${lines[0]}${lines.length > 1 ? ` (+${lines.length - 1} more lines)` : ""}`);
      if (!r.startsWith(code)) throw new Error(`SMTP: expected ${code}, got ${lines.at(-1)}`);
    };
    const say = (line: string, shown = line) => {
      transcript.push(`C: ${shown}`);
      sock.write(`${line}\r\n`);
    };

    const body = m.text
      .replace(/\r?\n/g, "\r\n")
      .split("\r\n")
      .map((l) => (l.startsWith(".") ? `.${l}` : l))
      .join("\r\n");
    const message = [
      `From: ${config.mail.from}`,
      `To: ${m.to}`,
      `Subject: ${encodeHeader(m.subject)}`,
      `Date: ${new Date().toUTCString()}`,
      `Message-ID: ${messageId}`,
      "MIME-Version: 1.0",
      "Content-Type: text/plain; charset=utf-8",
      "Content-Transfer-Encoding: 8bit",
      "",
      body,
    ].join("\r\n");

    (async () => {
      await expectCode("220");
      say("EHLO authscope-lab");
      await expectCode("250");
      say(`MAIL FROM:<${from}>`);
      await expectCode("250");
      say(`RCPT TO:<${m.to}>`);
      await expectCode("250");
      say("DATA");
      await expectCode("354");
      say(`${message}\r\n.`, `(headers and ${m.text.split("\n").length} lines of text, then a lone ".")`);
      await expectCode("250");
      say("QUIT");
      await expectCode("221");
      sock.end();
      resolve({ transcript, ms: performance.now() - started, messageId });
    })().catch((e) => {
      sock.destroy();
      reject(e);
    });
  });
}

export interface InboxMessage {
  id: string;
  to: string[];
  subject: string;
  at: string;
  text: string;
}

interface MailpitSummary {
  ID: string;
  To: { Address: string }[];
  Subject: string;
  Created: string;
}

/** The run's newest messages, from Mailpit's API. */
export async function inbox(runId: string, limit = 10): Promise<InboxMessage[]> {
  const q = new URLSearchParams({ query: `to:"@${inboxDomain(runId)}"`, limit: String(limit) });
  const r = await fetch(`${config.mail.apiUrl}/api/v1/search?${q}`, { signal: AbortSignal.timeout(3000) });
  if (!r.ok) throw new Error(`mail API: HTTP ${r.status}`);
  const { messages } = (await r.json()) as { messages: MailpitSummary[] };
  return Promise.all(
    messages.map(async (m) => {
      const full = (await (await fetch(`${config.mail.apiUrl}/api/v1/message/${m.ID}`, { signal: AbortSignal.timeout(3000) })).json()) as { Text?: string };
      return { id: m.ID, to: m.To.map((t) => t.Address), subject: m.Subject, at: m.Created, text: full.Text ?? "" };
    }),
  );
}

/** The newest message to this address whose text matches, as an attacker reading the mailbox would find it. */
export async function newestMatching(runId: string, to: string, pattern: RegExp): Promise<{ message: InboxMessage; match: RegExpMatchArray } | undefined> {
  for (const message of await inbox(runId, 25)) {
    if (!message.to.includes(to)) continue;
    const match = message.text.match(pattern);
    if (match) return { message, match };
  }
  return undefined;
}
