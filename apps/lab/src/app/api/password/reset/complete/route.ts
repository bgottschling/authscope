import { readJson } from "@/lib/http";
import { completeReset } from "@/lib/reset";
import { json, post } from "@/lib/route";

export const dynamic = "force-dynamic";

/** The reset page's form: the token from the link and a new password. */
export const POST = post(async (req) => {
  const b = await readJson<{ token?: string; password?: string }>(req);
  return json(await completeReset(b.token, b.password));
});
