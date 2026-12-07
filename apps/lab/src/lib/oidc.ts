import * as client from "openid-client";
import { config } from "./config";

const g = globalThis as unknown as { __authscopeOidc?: Promise<client.Configuration> };

/** Discovery runs once; on failure the next call retries. */
export function oidcConfig(): Promise<client.Configuration> {
  if (!g.__authscopeOidc) {
    g.__authscopeOidc = client
      .discovery(new URL(config.oidc.issuer), config.oidc.clientId, config.oidc.clientSecret)
      .catch((e) => {
        g.__authscopeOidc = undefined;
        throw e;
      });
  }
  return g.__authscopeOidc;
}

export { client };
