import { readJson, validRunId, problem } from "@/lib/http";
import { json, post } from "@/lib/route";
import { parseSamlSettings, SAML_ATTACKS, samlAttack, type SamlAttack } from "@/lib/saml";

export const dynamic = "force-dynamic";

/** The attacker's side: a changed or borrowed SAML response, posted to the SP under the run's settings. */
export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; attack?: string; settings?: unknown }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  if (!SAML_ATTACKS.includes(b.attack as SamlAttack)) return problem(400, `attack must be one of ${SAML_ATTACKS.join(", ")}`);
  return json(await samlAttack(b.runId, b.attack as SamlAttack, parseSamlSettings(b.settings)));
});
