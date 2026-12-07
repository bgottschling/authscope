// Passkey registration and sign-in. Each step emits an event with the decoded
// data and every check, then SimpleWebAuthn makes the authoritative decision.

import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { checkAssertion, checkRegistration, decodeClientDataJSON } from "@authscope/engine/passkey";
import { util, type Check } from "@authscope/engine";
import { config } from "./config";
import { emit } from "./events";
import { randomId, store, sweep, type PendingChallenge, type Session, type StoredCredential, type User } from "./store";
import { markFailed, recordSignIn, step } from "./telemetry";
import { checkVerifiedClaim } from "./verifier";
import { describeSession } from "./session";

const CHALLENGE_TTL_MS = 5 * 60 * 1000;
const ALG_NAMES: Record<number, string> = { [-7]: "ES256", [-8]: "EdDSA", [-257]: "RS256", [-37]: "PS256", [-35]: "ES384" };

export class FlowError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function latestPending(runId: string, kind: PendingChallenge["kind"]): PendingChallenge | undefined {
  let found: PendingChallenge | undefined;
  for (const p of store.challenges.values()) if (p.runId === runId && p.kind === kind && (!found || p.expiresAt > found.expiresAt)) found = p;
  return found;
}

function consume(challenge: string) {
  store.challenges.delete(challenge);
  store.usedChallenges.add(challenge);
}

function findCredential(id: string): { user: User; cred: StoredCredential } | undefined {
  for (const user of store.users.values()) {
    const cred = user.credentials.find((c) => c.id === id);
    if (cred) return { user, cred };
  }
}

function statusOf(checks: Check[]): "pass" | "fail" | "warn" {
  if (checks.some((c) => c.status === "fail")) return "fail";
  if (checks.some((c) => c.status === "warn")) return "warn";
  return "pass";
}

/** A replayed challenge gets its own check, so the reason is plain. */
function challengeFreshness(clientChallenge: string, pending?: PendingChallenge): Check {
  if (store.usedChallenges.has(clientChallenge)) {
    return { id: "challenge-fresh", label: "Challenge not used before", status: "fail", detail: "this challenge was already spent on an earlier ceremony: a replay", ruleId: "PK-04" };
  }
  if (!pending) return { id: "challenge-fresh", label: "Challenge still pending", status: "fail", detail: "no open challenge for this run: it expired or was never issued", ruleId: "PK-04" };
  return { id: "challenge-fresh", label: "Challenge single-use and unexpired", status: "pass", detail: `expires in ${Math.round((pending.expiresAt - Date.now()) / 1000)}s` };
}

// ---------- Registration ----------

export async function registrationOptions(runId: string, username: string) {
  return step("passkey.register.options", { "authscope.run": runId }, async () => {
    sweep();
    if (!/^[a-z0-9._-]{3,32}$/i.test(username)) throw new FlowError(400, "username: 3-32 letters, digits, dots, dashes or underscores");
    emit({ runId, from: "browser", to: "app", kind: "request", label: "POST /api/passkey/register/options", payload: { username } });

    let userId = store.usersByName.get(username.toLowerCase());
    let user = userId ? store.users.get(userId) : undefined;
    if (!user) {
      userId = randomId(16);
      user = { id: userId, name: username, credentials: [] };
      store.users.set(userId, user);
      store.usersByName.set(username.toLowerCase(), userId);
    }

    const options = await generateRegistrationOptions({
      rpName: config.rpName,
      rpID: config.rpId,
      userName: user.name,
      userID: util.base64UrlToBytes(user.id) as Uint8Array<ArrayBuffer>,
      attestationType: "none",
      excludeCredentials: user.credentials.map((c) => ({ id: c.id, transports: c.transports })),
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      timeout: 120_000,
    });
    store.challenges.set(options.challenge, { challenge: options.challenge, kind: "register", runId, userId: user.id, expiresAt: Date.now() + CHALLENGE_TTL_MS });

    emit({
      runId,
      from: "app",
      to: "browser",
      kind: "response",
      label: "Registration options (a fresh challenge)",
      status: "info",
      payload: {
        challenge: options.challenge,
        rp: options.rp,
        user: { name: options.user.name, id: options.user.id },
        algorithms: options.pubKeyCredParams.map((p) => ALG_NAMES[p.alg] ?? p.alg),
        authenticatorSelection: options.authenticatorSelection,
        attestation: options.attestation,
        excludeCredentials: `${options.excludeCredentials?.length ?? 0} already registered`,
        challengeExpiresIn: `${CHALLENGE_TTL_MS / 1000}s`,
      },
    });
    return options;
  });
}

export async function registrationVerify(runId: string, submitted: RegistrationResponseJSON | undefined, attack?: string) {
  return step("passkey.register.verify", { "authscope.run": runId, "authscope.attack": attack ?? "none" }, async () => {
    let response = submitted;
    if (attack === "replay") {
      const old = store.lastRegistration.get(runId) as RegistrationResponseJSON | undefined;
      if (!old) throw new FlowError(409, "register a passkey once first, so there's an old response to replay");
      response = old;
      emit({ runId, from: "attacker", to: "app", kind: "attack", label: "Replays an old registration response", status: "warn", payload: { note: "The attacker captured an earlier, valid registration response and sends it again." } });
    } else {
      emit({ runId, from: "browser", to: "app", kind: "request", label: "POST /api/passkey/register/verify", payload: { credentialId: response?.id, transports: response?.response?.transports } });
    }
    if (!response?.response?.clientDataJSON || !response.response.attestationObject) throw new FlowError(400, "registration response is incomplete");

    const clientChallenge = decodeClientDataJSON(response.response.clientDataJSON).challenge;
    const pending = latestPending(runId, "register");
    const engine = await checkRegistration(
      { clientDataJSON: response.response.clientDataJSON, attestationObject: response.response.attestationObject },
      { challenge: pending?.challenge, origins: [config.publicUrl], rpId: config.rpId, userVerification: "required" },
    );
    const checks = [challengeFreshness(clientChallenge, pending), ...engine.checks];

    const fail = (reason: string) => {
      markFailed(reason);
      emit({ runId, from: "app", to: attack ? "attacker" : "browser", kind: "response", label: `Rejected: ${reason}`, status: "fail", checks, payload: decodedRegistration(engine) });
      throw new FlowError(400, reason);
    };
    if (!pending || pending.challenge !== clientChallenge) return fail(store.usedChallenges.has(clientChallenge) ? "the challenge was already used" : "challenge mismatch");

    let verification;
    try {
      verification = await verifyRegistrationResponse({
        response,
        expectedChallenge: pending.challenge,
        expectedOrigin: config.publicUrl,
        expectedRPID: config.rpId,
        requireUserVerification: true,
      });
    } catch (e) {
      return fail((e as Error).message);
    }
    if (!verification.verified) return fail("verification failed");

    consume(pending.challenge);
    const info = verification.registrationInfo;
    const user = store.users.get(pending.userId!)!;
    const attested = engine.attestation.authData.attestedCredential!;
    const cred: StoredCredential = {
      id: info.credential.id,
      publicKey: info.credential.publicKey,
      publicKeyJwk: attested.publicKey,
      counter: info.credential.counter,
      transports: response.response.transports,
      aaguid: info.aaguid,
      authenticatorName: friendlyName(info.passkeyProviderMetadata?.friendlyNames) ?? attested.authenticatorName,
      backedUp: info.credentialBackedUp,
      createdAt: Date.now(),
    };
    user.credentials.push(cred);
    store.lastRegistration.set(runId, response);

    emit({
      runId,
      from: "app",
      to: "browser",
      kind: "response",
      label: "Passkey registered",
      status: statusOf(checks),
      checks,
      payload: { ...decodedRegistration(engine), stored: { user: user.name, credentialId: cred.id, authenticator: cred.authenticatorName ?? "unknown", deviceType: info.credentialDeviceType } },
    });
    return { verified: true, credentialId: cred.id, authenticator: cred.authenticatorName };
  });
}

function decodedRegistration(r: Awaited<ReturnType<typeof checkRegistration>>) {
  const ad = r.attestation.authData;
  return {
    clientData: { type: r.clientData.type, challenge: r.clientData.challenge, origin: r.clientData.origin },
    attestationFormat: r.attestation.fmt,
    authenticatorData: {
      rpIdHash: ad.rpIdHash,
      flags: { userPresent: ad.flags.up, userVerified: ad.flags.uv, backupEligible: ad.flags.be, backedUp: ad.flags.bs },
      signCount: ad.signCount,
    },
    credential: ad.attestedCredential && {
      id: ad.attestedCredential.credentialId,
      aaguid: ad.attestedCredential.aaguid,
      authenticator: ad.attestedCredential.authenticatorName ?? "unknown",
      algorithm: ad.attestedCredential.publicKey.algName,
      publicKey: ad.attestedCredential.publicKey.jwk,
    },
  };
}

// ---------- Sign-in and step-up ----------

export async function authenticationOptions(runId: string, stepUp?: Session) {
  return step(stepUp ? "passkey.stepup.options" : "passkey.login.options", { "authscope.run": runId }, async () => {
    sweep();
    emit({ runId, from: "browser", to: "app", kind: "request", label: stepUp ? "POST /api/passkey/login/options (step-up)" : "POST /api/passkey/login/options" });
    const user = stepUp?.userId ? store.users.get(stepUp.userId) : undefined;
    const options = await generateAuthenticationOptions({
      rpID: config.rpId,
      userVerification: "required",
      timeout: 120_000,
      // Empty for sign-in: discoverable passkeys let the user pick an account.
      allowCredentials: user?.credentials.map((c) => ({ id: c.id, transports: c.transports })) ?? [],
    });
    store.challenges.set(options.challenge, {
      challenge: options.challenge,
      kind: stepUp ? "stepup" : "login",
      runId,
      sessionId: stepUp?.id,
      userId: user?.id,
      expiresAt: Date.now() + CHALLENGE_TTL_MS,
    });
    emit({
      runId,
      from: "app",
      to: "browser",
      kind: "response",
      label: stepUp ? "Step-up options: prove it's you again" : "Sign-in options (a fresh challenge)",
      status: "info",
      payload: { challenge: options.challenge, rpId: options.rpId, userVerification: options.userVerification, allowCredentials: options.allowCredentials?.length ? `${options.allowCredentials.length} of this user's passkeys` : "any (discoverable)" },
    });
    return options;
  });
}

export async function authenticationVerify(
  runId: string,
  submitted: AuthenticationResponseJSON | undefined,
  opts: { attack?: string; stepUp?: Session; startSession?: (s: Omit<Session, "id" | "createdAt" | "expiresAt">) => Session } = {},
): Promise<{ verified: true; stepUp?: true; user?: string; verifiedPerson?: boolean }> {
  const { attack, stepUp } = opts;
  return step(stepUp ? "passkey.stepup.verify" : "passkey.login.verify", { "authscope.run": runId, "authscope.attack": attack ?? "none" }, async () => {
    if (!submitted?.response?.clientDataJSON) throw new FlowError(400, "sign-in response is incomplete");
    let response = submitted;
    if (attack === "phishing") {
      const cd = JSON.parse(util.fromUtf8(util.base64UrlToBytes(response.response.clientDataJSON)));
      const realOrigin = cd.origin;
      cd.origin = config.phishingOrigin;
      response = { ...response, response: { ...response.response, clientDataJSON: util.bytesToBase64Url(util.utf8(JSON.stringify(cd))) } };
      emit({
        runId,
        from: "attacker",
        to: "app",
        kind: "attack",
        label: `Look-alike site relays the sign-in from ${new URL(config.phishingOrigin).host}`,
        status: "warn",
        payload: { realOrigin, recordedOrigin: config.phishingOrigin, note: "The origin the browser records is inside the signed data. Changing it after signing breaks the signature; leaving it shows the look-alike origin." },
      });
    } else {
      emit({ runId, from: "browser", to: "app", kind: "request", label: "POST /api/passkey/login/verify", payload: { credentialId: response.id, userHandle: response.response.userHandle } });
    }

    const found = findCredential(response.id);
    const clientChallenge = decodeClientDataJSON(response.response.clientDataJSON).challenge;
    const pending = latestPending(runId, stepUp ? "stepup" : "login");
    const engine = await checkAssertion(
      { clientDataJSON: response.response.clientDataJSON, authenticatorData: response.response.authenticatorData, signature: response.response.signature, userHandle: response.response.userHandle },
      { challenge: pending?.challenge, origins: [config.publicUrl], rpId: config.rpId, userVerification: "required", publicKey: found?.cred.publicKeyJwk, storedSignCount: found?.cred.counter },
    );
    const checks: Check[] = [
      found
        ? { id: "known-credential", label: "Credential is registered here", status: "pass", detail: `${found.user.name} · ${found.cred.authenticatorName ?? "unknown authenticator"}` }
        : { id: "known-credential", label: "Credential is registered here", status: "fail", detail: "no user has this credential ID; it was made for another site or deleted" },
      challengeFreshness(clientChallenge, pending),
      ...engine.checks,
    ];
    if (stepUp && found && found.user.id !== stepUp.userId) checks.push({ id: "same-user", label: "Same user as the session", status: "fail", detail: "a different user's passkey" });

    const decoded = {
      clientData: { type: engine.clientData.type, challenge: engine.clientData.challenge, origin: engine.clientData.origin },
      authenticatorData: {
        rpIdHash: engine.authData.rpIdHash,
        flags: { userPresent: engine.authData.flags.up, userVerified: engine.authData.flags.uv, backupEligible: engine.authData.flags.be, backedUp: engine.authData.flags.bs },
        signCount: engine.authData.signCount,
      },
      signature: util.mask(response.response.signature, 6),
    };
    const startedAt = pending ? pending.expiresAt - CHALLENGE_TTL_MS : undefined;
    const fail = (reason: string) => {
      markFailed(reason);
      if (!stepUp) recordSignIn("passkey", "failure", undefined, attack);
      emit({ runId, from: "app", to: attack ? "attacker" : "browser", kind: "response", label: `Rejected: ${reason}`, status: "fail", checks, payload: decoded });
      throw new FlowError(401, reason);
    };
    if (!found) return fail("unknown credential");
    if (!pending || pending.challenge !== clientChallenge) return fail(store.usedChallenges.has(clientChallenge) ? "the challenge was already used" : "challenge mismatch");
    if (stepUp && found.user.id !== stepUp.userId) return fail("a different user's passkey");

    let verification;
    try {
      verification = await verifyAuthenticationResponse({
        response,
        expectedChallenge: pending.challenge,
        expectedOrigin: config.publicUrl,
        expectedRPID: config.rpId,
        credential: { id: found.cred.id, publicKey: found.cred.publicKey as Uint8Array<ArrayBuffer>, counter: found.cred.counter, transports: found.cred.transports },
        requireUserVerification: true,
      });
    } catch (e) {
      return fail(attack === "phishing" ? `the look-alike gets nothing usable (${(e as Error).message})` : (e as Error).message);
    }
    if (!verification.verified) return fail("signature check failed");

    consume(pending.challenge);
    found.cred.counter = verification.authenticationInfo.newCounter;

    if (stepUp) {
      stepUp.lastUserVerifiedAt = Date.now();
      emit({ runId, from: "app", to: "browser", kind: "response", label: "Step-up passed: sensitive actions open for 2 min", status: statusOf(checks), checks, payload: decoded });
      return { verified: true, stepUp: true };
    }

    // Verified identity: is there a claim, and is it bound to this passkey?
    const user = found.user;
    let verifiedPerson = false;
    if (user.verifiedClaim) {
      const vc = await checkVerifiedClaim(user.verifiedClaim, user.id, found.cred.publicKeyJwk.jwk);
      verifiedPerson = vc.signature && vc.subject && vc.bound;
      checks.push(
        { id: "claim-signature", label: "Verified-identity claim signed by the verifier", status: vc.signature ? "pass" : "fail" },
        {
          id: "claim-binding",
          label: "Claim is bound to this passkey (cnf.jkt)",
          status: vc.bound ? "pass" : "warn",
          detail: vc.bound ? `jkt ${vc.jkt.slice(0, 12)}…` : `claim names key ${vc.jkt.slice(0, 12)}…, this passkey is ${vc.usedJkt.slice(0, 12)}…: signed in as a device only, not a verified person; step up to verify`,
        },
      );
    }

    const session = opts.startSession!({
      userId: user.id,
      method: "passkey",
      subject: user.name,
      lastUserVerifiedAt: verification.authenticationInfo.userVerified ? Date.now() : undefined,
      credentialId: found.cred.id,
      verifiedPerson,
    });
    const seconds = startedAt ? (Date.now() - startedAt) / 1000 : undefined;
    recordSignIn("passkey", "success", seconds, attack);
    emit({
      runId,
      from: "app",
      to: "browser",
      kind: "response",
      label: verifiedPerson ? `Signed in as ${user.name}, a verified person` : user.verifiedClaim ? `Signed in as ${user.name}: device only, step up to verify` : `Signed in as ${user.name}`,
      status: statusOf(checks),
      checks,
      payload: { ...decoded, session: describeSession(session) },
    });
    return { verified: true, user: user.name, verifiedPerson };
  });
}

export { statusOf, CHALLENGE_TTL_MS };

function friendlyName(names?: Record<string, string>): string | undefined {
  if (!names) return undefined;
  return names["en-US"] ?? names.en ?? Object.values(names)[0];
}
