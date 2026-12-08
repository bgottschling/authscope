import { decodeJwt, exportJWK, generateKeyPair } from "jose";
import { emit } from "@/lib/events";
import { json, readJson, validRunId, problem } from "@/lib/http";
import { post } from "@/lib/route";
import { getSession } from "@/lib/session";
import { setVerifiedClaim, userById } from "@/lib/store";
import { step } from "@/lib/telemetry";
import { issueVerifiedClaim } from "@/lib/verifier";

export const dynamic = "force-dynamic";

/** Simulated identity verification: issues an "IAL2" claim bound to the passkey in use. */
export const POST = post(async (req) => {
  const { runId, attack } = await readJson<{ runId?: string; attack?: string }>(req);
  if (!validRunId(runId)) return problem(400, "runId is required");
  const session = await getSession(req);
  const user = session?.userId ? await userById(session.userId) : undefined;
  const cred = user?.credentials.find((c) => c.id === session?.credentialId);
  if (!session || !user || !cred) return problem(401, "sign in with a passkey first; the claim gets bound to that passkey");

  return step("verifier.issue", { "authscope.run": runId, "authscope.attack": attack ?? "none" }, async () => {
    emit({ runId, from: "browser", to: "verifier", kind: "request", label: "Verify my identity (simulated)", payload: { subject: user.name, bindTo: `passkey ${cred.id.slice(0, 12)}…`, note: "A real verifier would check an ID document and a live selfie here. This mock checks nothing." } });

    let bindJwk = cred.publicKeyJwk.jwk;
    if (attack === "unbound") {
      const other = await generateKeyPair("ES256", { extractable: true });
      bindJwk = await exportJWK(other.publicKey);
      emit({ runId, from: "attacker", to: "verifier", kind: "attack", label: "Gets the claim bound to a different key", status: "warn", payload: { note: "The claim will name a key that isn't this passkey, as if it were issued for someone else's device." } });
    }
    const { token, jkt } = await issueVerifiedClaim(user.id, bindJwk);
    await setVerifiedClaim(user.id, token);
    const claims = decodeJwt(token);
    emit({
      runId,
      from: "verifier",
      to: "browser",
      kind: "response",
      label: "Signed IAL2 claim, bound to a key by cnf.jkt",
      status: "info",
      payload: { claims, boundKeyThumbprint: jkt, next: "Sign in with a passkey: the app checks the claim's signature and that cnf.jkt names the passkey you used." },
    });
    return json({ issued: true, jkt });
  });
});
