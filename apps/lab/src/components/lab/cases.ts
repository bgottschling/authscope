// Real cases, each checked against its primary source in the research
// (reports/AuthScope presentation design research.md). Rules link a case to
// the attack it shows.

export interface Case {
  id: string;
  when: string;
  title: string;
  text: string;
  rules: string[];
  href: string;
  source: string;
}

export const CASES: Partial<Record<string, readonly Case[]>> = {
  saml: [
    {
      id: "cve-2024-45409",
      when: "September 2024 · ruby-saml, GitLab",
      title: "One signed document was enough to sign in as anyone",
      text: "A wrong XPath meant the signature check and the identity read could land on different elements. GitLab warned that MFA at the IdP did not stop it.",
      rules: ["SAML-02"],
      href: "https://github.com/advisories/GHSA-jw9c-mfg7-9rx2",
      source: "GitHub advisory",
    },
    {
      id: "on-breaking-saml",
      when: "2012 · USENIX Security",
      title: "11 of 14 SAML frameworks fell to signature wrapping",
      text: "Researchers wrapped signed assertions in Salesforce, Shibboleth and others. The fix they gave: use only the element the signature verified.",
      rules: ["SAML-02"],
      href: "https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/somorovsky",
      source: "USENIX paper",
    },
    {
      id: "duo-comment",
      when: "February 2018 · python-saml, ruby-saml and others",
      title: "A comment cut the user's name short",
      text: "Libraries read only the text before an XML comment in NameID, while the signature ignored comments. Several CVEs, CVE-2017-11427 among them.",
      rules: ["SAML-03"],
      href: "https://www.kb.cert.org/vuls/id/475445",
      source: "CERT note VU#475445",
    },
    {
      id: "xml-crypto-keyinfo",
      when: "May 2024 · xml-crypto",
      title: "The key inside the message was trusted",
      text: "CVE-2024-32962: by default, xml-crypto verified with a certificate the document carried, even over the one configured. Rated 10 out of 10.",
      rules: ["SAML-07"],
      href: "https://github.com/advisories/GHSA-2xp3-57p7-qf4v",
      source: "GitHub advisory",
    },
    {
      id: "grafana-replay",
      when: "September 2026 · Grafana Enterprise",
      title: "Turning on IdP-initiated sign-in turned off InResponseTo checks",
      text: "CVE-2026-12704: with IdP-initiated login enabled, captured responses could be replayed.",
      rules: ["SAML-04"],
      href: "https://grafana.com/security/security-advisories/cve-2026-12704/",
      source: "Grafana advisory",
    },
    {
      id: "authentik-conditions",
      when: "May 2026 · authentik",
      title: "Conditions ignored: no expiry, no audience",
      text: "CVE-2026-41577: authentik's SAML source skipped the Conditions element, so neither the time window nor the audience was checked.",
      rules: ["SAML-05", "SAML-06"],
      href: "https://github.com/goauthentik/authentik/security/advisories/GHSA-4v4x-x5pr-8gp2",
      source: "GitHub advisory",
    },
    {
      id: "ivanti-xxe",
      when: "February 2024 · Ivanti Connect Secure",
      title: "XXE in the SAML component",
      text: "CVE-2024-22024: the SAML component resolved external entities, a flaw introduced while fixing another SAML bug.",
      rules: ["XXE"],
      href: "https://cveawg.mitre.org/api/cve/CVE-2024-22024",
      source: "CVE record",
    },
    {
      id: "golden-saml",
      when: "2020–21 · the SolarWinds campaign",
      title: "Golden SAML: what no SP check stops",
      text: "With the IdP's own signing key, the attackers forged tokens every SP accepted. Every check in this lab passes for them: the defense is protecting the key.",
      rules: [],
      href: "https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-008a",
      source: "CISA advisory AA21-008A",
    },
  ],
  totp: [
    {
      id: "authquake",
      when: "2024 · Microsoft MFA",
      title: "AuthQuake: ten wrong codes per session, and no limit on sessions",
      text: "Guessing passed even odds in about 70 minutes. RFC 4226 already said lockouts must count across sessions.",
      rules: ["TOTP-03"],
      href: "https://www.oasis.security/blog/oasis-security-research-team-discovers-microsoft-azure-mfa-bypass",
      source: "Oasis Security write-up",
    },
  ],
  email: [
    {
      id: "cve-2023-7028",
      when: "January 2024 · GitLab",
      title: "Reset emails went to an address the attacker supplied",
      text: "CVE-2023-7028, rated 10 out of 10: a second, unverified address in the request also received the reset link. RESET-01 is the closest lab rule: there, the Host header decides where the link points.",
      rules: ["RESET-01"],
      href: "https://nvd.nist.gov/vuln/detail/CVE-2023-7028",
      source: "NVD record",
    },
  ],
};

export const casesFor = (module: string, rule?: string): Case[] => (CASES[module] ?? []).filter((c) => !rule || c.rules.includes(rule));
