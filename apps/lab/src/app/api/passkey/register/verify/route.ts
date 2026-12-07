import type { RegistrationResponseJSON } from "@simplewebauthn/server";
import { json, readJson, validRunId, problem } from "@/lib/http";
import { registrationVerify } from "@/lib/passkey";
import { post } from "@/lib/route";

export const dynamic = "force-dynamic";

export const POST = post(async (req) => {
  const { runId, response, attack } = await readJson<{ runId?: string; response?: RegistrationResponseJSON; attack?: string }>(req);
  if (!validRunId(runId)) return problem(400, "runId is required");
  return json(await registrationVerify(runId, response, attack === "replay" ? "replay" : undefined));
});
