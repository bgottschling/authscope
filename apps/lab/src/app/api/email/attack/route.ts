import { attackerOwnLink, guessEmailCode, scanLinks } from "@/lib/email";
import { readJson, validRunId, problem } from "@/lib/http";
import { enumerateByReset, poisonResetLink, replayResetLink } from "@/lib/reset";
import { json, post } from "@/lib/route";

export const dynamic = "force-dynamic";

/**
 * The attacker's side of email sign-in and reset: guess an emailed code, a
 * mail scanner that opens links, the attacker's own link (login CSRF), Host
 * header poisoning, an old reset link, and probing the reset form.
 */
export const POST = post(async (req) => {
  const b = await readJson<{
    runId?: string;
    username?: string;
    attack?: string;
    leaky?: boolean;
    limited?: boolean;
    oneClick?: boolean;
    bind?: boolean;
    linkFromHost?: boolean;
    singleUse?: boolean;
    signOutEverywhere?: boolean;
  }>(req);
  if (!validRunId(b.runId)) return problem(400, "runId is required");
  const reset = { leaky: b.leaky === true, linkFromHost: b.linkFromHost === true, singleUse: b.singleUse !== false, signOutEverywhere: b.signOutEverywhere !== false };
  switch (b.attack) {
    case "guess-code":
      return json(await guessEmailCode(b.runId, b.username, { leaky: false, limited: b.limited !== false }));
    case "scanner":
      return json(await scanLinks(b.runId, b.username));
    case "own-link":
      return json(await attackerOwnLink(b.runId, { leaky: false, oneClick: b.oneClick === true, bind: b.bind !== false }));
    case "reset-host":
      return json(await poisonResetLink(b.runId, b.username, reset));
    case "reset-replay":
      return json(await replayResetLink(b.runId, b.username));
    case "reset-enumerate":
      return json(await enumerateByReset(b.runId, b.leaky === true));
    default:
      return problem(400, "attack must be guess-code, scanner, own-link, reset-host, reset-replay or reset-enumerate");
  }
});
