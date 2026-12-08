import { readJson, validRunId, problem } from "@/lib/http";
import { json, post } from "@/lib/route";
import { parseSamlSettings, saveSamlSettings } from "@/lib/saml";

export const dynamic = "force-dynamic";

/** The SP's checks for this run, saved before a sign-in so the response is judged by them. */
export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; settings?: unknown }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  const settings = parseSamlSettings(b.settings);
  await saveSamlSettings(b.runId, settings);
  return json({ settings });
});
