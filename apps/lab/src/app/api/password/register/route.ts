import { readJson, validRunId, problem } from "@/lib/http";
import { parseStorage, registerPassword } from "@/lib/password";
import { json, post } from "@/lib/route";
import { sweep } from "@/lib/store";

export const dynamic = "force-dynamic";

export const POST = post(async (req) => {
  const b = await readJson<{ runId?: string; username?: string; password?: string; storage?: string; enforcePolicy?: boolean; throttled?: boolean }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  await sweep();
  const result = await registerPassword({
    runId: b.runId,
    username: b.username ?? "",
    password: b.password ?? "",
    storage: parseStorage(b.storage),
    enforcePolicy: b.enforcePolicy !== false,
    throttled: b.throttled !== false,
  });
  return json(result, 201);
});
