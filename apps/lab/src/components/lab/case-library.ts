// Real cases for every module, from AuthScope's case research (December 2026). Each was checked
// against a fetched primary source: a company statement, regulator order, CVE record, advisory or
// researcher write-up. Text in backticks is code. Rows marked unchecked have a primary source that could not be read
// automatically; they stay hidden until someone opens the source by hand and removes the flag.

export interface LibraryCase {
  module: string;
  name: string;
  when: string;
  text: string;
  rules: string[];
  sources: { label: string; href: string }[];
  unchecked?: true;
}

export const LIBRARY: readonly LibraryCase[] = [
  {
    "module": "passwords",
    "name": "RockYou",
    "when": "2009; FTC 2012",
    "text": "32M accounts; passwords stored in plain text (per press); SQL injection; FTC: $250,000 and 20 years of audits",
    "rules": [
      "PW-01"
    ],
    "sources": [
      {
        "label": "FTC",
        "href": "https://www.ftc.gov/news-events/news/press-releases/2012/03/ftc-charges-security-flaws-rockyou-game-site-exposed-32-million-email-addresses-passwords"
      },
      {
        "label": "TechCrunch",
        "href": "https://techcrunch.com/2009/12/14/rockyou-hack-security-myspace-facebook-passwords/"
      }
    ]
  },
  {
    "module": "passwords",
    "name": "LinkedIn",
    "when": "2012; full dump 2016",
    "text": "164.6M unsalted SHA-1 hashes, mostly cracked within days; one crack reveals every identical password",
    "rules": [
      "PW-02"
    ],
    "sources": [
      {
        "label": "HIBP",
        "href": "https://haveibeenpwned.com/Breach/LinkedIn"
      },
      {
        "label": "LinkedIn",
        "href": "https://www.linkedin.com/blog/member/trust-and-safety/protecting-our-members"
      }
    ]
  },
  {
    "module": "passwords",
    "name": "Adobe",
    "when": "2013",
    "text": "152.4M records; passwords encrypted, not hashed (64-bit block cipher in ECB mode), plus plain-text hints",
    "rules": [
      "PW-02"
    ],
    "sources": [
      {
        "label": "HIBP",
        "href": "https://haveibeenpwned.com/Breach/Adobe"
      },
      {
        "label": "Sophos (archived)",
        "href": "https://web.archive.org/web/20201212150051/https://nakedsecurity.sophos.com/2013/11/04/anatomy-of-a-password-disaster-adobes-giant-sized-cryptographic-blunder/"
      }
    ]
  },
  {
    "module": "passwords",
    "name": "Ashley Madison",
    "when": "2015",
    "text": "bcrypt cost 12 undone by an MD5 `$loginkey`; more than 11.2M passwords recovered \"in days, not years\"",
    "rules": [
      "PW-02"
    ],
    "sources": [
      {
        "label": "CynoSure Prime",
        "href": "https://blog.cynosureprime.com/2015/09/how-we-cracked-millions-of-ashley.html"
      }
    ]
  },
  {
    "module": "passwords",
    "name": "Facebook/Instagram logs",
    "when": "2019; DPC 2024",
    "text": "Passwords readable in internal logs; €91M fine",
    "rules": [
      "PW-01"
    ],
    "sources": [
      {
        "label": "Meta",
        "href": "https://about.fb.com/news/2019/03/keeping-passwords-secure/"
      },
      {
        "label": "DPC",
        "href": "https://www.dataprotection.ie/en/news-media/press-releases/DPC-announces-91-million-fine-of-Meta"
      }
    ]
  },
  {
    "module": "passwords",
    "name": "LastPass",
    "when": "2022; ICO 2025",
    "text": "Vault backups stolen; older accounts had PBKDF2 iteration counts as low as 1–500; £1.2M fine",
    "rules": [
      "PW-02"
    ],
    "sources": [
      {
        "label": "LastPass",
        "href": "https://blog.lastpass.com/2022/12/notice-of-recent-security-incident/"
      },
      {
        "label": "Krebs",
        "href": "https://krebsonsecurity.com/2023/09/experts-fear-crooks-are-cracking-keys-stolen-in-lastpass-breach/"
      },
      {
        "label": "ICO",
        "href": "https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2025/12/password-manager-provider-fined"
      }
    ]
  },
  {
    "module": "passwords",
    "name": "Twitter admin",
    "when": "2009; FTC 2010",
    "text": "Automated guessing found an admin password that was a lowercase dictionary word; no lockout",
    "rules": [
      "PW-03",
      "PW-04"
    ],
    "sources": [
      {
        "label": "FTC complaint",
        "href": "https://www.ftc.gov/sites/default/files/documents/cases/2010/06/100624twittercmpt.pdf"
      }
    ]
  },
  {
    "module": "passwords",
    "name": "23andMe",
    "when": "2023; ICO 2025",
    "text": "Credential stuffing reached ~14,000 accounts, then 6.9M people through DNA Relatives; £2.31M fine",
    "rules": [
      "PW-06"
    ],
    "sources": [
      {
        "label": "ICO",
        "href": "https://ico.org.uk/about-the-ico/media-centre/news-and-blogs/2025/06/23andme-fined-for-failing-to-protect-uk-users-genetic-data/"
      },
      {
        "label": "TechCrunch",
        "href": "https://techcrunch.com/2023/12/04/23andme-confirms-hackers-stole-ancestry-data-on-6-9-million-users/"
      }
    ]
  },
  {
    "module": "passwords",
    "name": "Snowflake customers / UNC5537",
    "when": "2024",
    "text": "Credentials stolen by infostealers years earlier, no MFA; ~165 organizations notified; ≥79.7% of accounts used had prior exposure",
    "rules": [
      "PW-06"
    ],
    "sources": [
      {
        "label": "Mandiant",
        "href": "https://cloud.google.com/blog/topics/threat-intelligence/unc5537-snowflake-data-theft-extortion"
      }
    ]
  },
  {
    "module": "passwords",
    "name": "PayPal",
    "when": "NYDFS 2025",
    "text": "34,942 accounts; no MFA, CAPTCHA or rate limiting; $2M penalty",
    "rules": [
      "PW-06",
      "PW-04"
    ],
    "sources": [
      {
        "label": "NYDFS",
        "href": "https://www.dfs.ny.gov/reports_and_publications/press_releases/pr20250123"
      }
    ]
  },
  {
    "module": "passwords",
    "name": "Midnight Blizzard vs Microsoft",
    "when": "2023–24",
    "text": "Low-volume spray against a legacy test-tenant account with no MFA, through residential proxies; led to executives' email",
    "rules": [
      "PW-07"
    ],
    "sources": [
      {
        "label": "MSRC",
        "href": "https://www.microsoft.com/en-us/msrc/blog/2024/01/microsoft-actions-following-attack-by-nation-state-actor-midnight-blizzard"
      },
      {
        "label": "Microsoft",
        "href": "https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/"
      }
    ]
  },
  {
    "module": "passwords",
    "name": "Twitter lookup oracle",
    "when": "2021 bug; 2022 disclosure",
    "text": "The login flow revealed which account an email or phone number belonged to; 5.4M accounts scraped",
    "rules": [
      "PW-05"
    ],
    "sources": [
      {
        "label": "X blog",
        "href": "https://blog.x.com/en/privacy/an-issue-affecting-some-anonymous-accounts"
      },
      {
        "label": "HackerOne",
        "href": "https://hackerone.com/reports/1439026"
      }
    ]
  },
  {
    "module": "passwords",
    "name": "Twilio Authy",
    "when": "2024",
    "text": "Unauthenticated endpoint confirmed ~33.4M phone numbers",
    "rules": [
      "PW-05"
    ],
    "sources": [
      {
        "label": "Twilio",
        "href": "https://www.twilio.com/en-us/changelog/Security_Alert_Authy_App_Android_iOS"
      },
      {
        "label": "BleepingComputer",
        "href": "https://www.bleepingcomputer.com/news/security/hackers-abused-api-to-verify-millions-of-authy-mfa-phone-numbers/"
      }
    ]
  },
  {
    "module": "email",
    "name": "GitLab CVE-2023-7028",
    "when": "Jan 2024",
    "text": "Reset email sent to an unverified address supplied in the request (a JSON array); CVSS 10; added to CISA's exploited-vulnerabilities list",
    "rules": [
      "RESET-01"
    ],
    "sources": [
      {
        "label": "GitLab",
        "href": "https://docs.gitlab.com/releases/patches/patch-release-gitlab-16-7-2-released/"
      },
      {
        "label": "NVD",
        "href": "https://nvd.nist.gov/vuln/detail/CVE-2023-7028"
      }
    ]
  },
  {
    "module": "email",
    "name": "Django CVE-2012-4520",
    "when": "2012",
    "text": "Reset link built from a crafted Host header; the origin of `ALLOWED_HOSTS`",
    "rules": [
      "RESET-01"
    ],
    "sources": [
      {
        "label": "Django",
        "href": "https://www.djangoproject.com/weblog/2012/oct/17/security/"
      },
      {
        "label": "Kettle 2013",
        "href": "https://www.skeletonscribe.net/2013/05/practical-http-host-header-attacks.html"
      }
    ]
  },
  {
    "module": "email",
    "name": "Pimcore CVE-2024-23648",
    "when": "2024",
    "text": "A 24-hour token leaked to an attacker-controlled Host",
    "rules": [
      "RESET-01"
    ],
    "sources": [
      {
        "label": "GHSA",
        "href": "https://github.com/pimcore/admin-ui-classic-bundle/security/advisories/GHSA-mrqg-mwh7-q94j"
      }
    ]
  },
  {
    "module": "email",
    "name": "Joomla CVE-2026-129373",
    "when": "Nov 2026",
    "text": "Pending reset tokens survived a password change (versions 1.6.0 through 6.2.0)",
    "rules": [
      "RESET-02"
    ],
    "sources": [
      {
        "label": "Joomla",
        "href": "https://developer.joomla.org/security-centre/1134-20261136-core-password-reset-token-not-invalidated-on-password-change.html"
      }
    ]
  },
  {
    "module": "email",
    "name": "Vikunja CVE-2026-28268",
    "when": "Feb 2026",
    "text": "Tokens not invalidated on use, and a cleanup bug meant they never expired",
    "rules": [
      "RESET-02"
    ],
    "sources": [
      {
        "label": "GHSA",
        "href": "https://github.com/go-vikunja/vikunja/security/advisories/GHSA-rfjg-6m84-crj2"
      }
    ]
  },
  {
    "module": "email",
    "name": "Twitter/X",
    "when": "2021–2022",
    "text": "Mobile sessions stayed alive after a voluntary password reset",
    "rules": [
      "RESET-03"
    ],
    "sources": [
      {
        "label": "X blog",
        "href": "https://blog.x.com/en/privacy/an-issue-impacting-password-resets"
      }
    ]
  },
  {
    "module": "email",
    "name": "Apache Airflow CVE-2023-40273",
    "when": "2023",
    "text": "Sessions survived an admin password reset; stateless cookies could not be revoked",
    "rules": [
      "RESET-03"
    ],
    "sources": [
      {
        "label": "oss-security",
        "href": "https://www.openwall.com/lists/oss-security/2023/08/23/1"
      }
    ]
  },
  {
    "module": "email",
    "name": "Facebook reset code",
    "when": "2016",
    "text": "6-digit code; beta hosts had no rate limit; $15,000 bounty",
    "rules": [
      "EMAIL-01"
    ],
    "sources": [
      {
        "label": "Prakash",
        "href": "https://www.anandpraka.sh/2016/03/how-i-could-have-hacked-your-facebook.html"
      },
      {
        "label": "SecurityWeek",
        "href": "https://www.securityweek.com/facebook-password-reset-flaw-earns-researcher-15000/"
      }
    ]
  },
  {
    "module": "email",
    "name": "Microsoft account recovery",
    "when": "2021",
    "text": "7-digit code; concurrent requests from many IPs got past the rate limits; $50,000 bounty",
    "rules": [
      "EMAIL-01"
    ],
    "sources": [
      {
        "label": "Muthiyah",
        "href": "https://thezerohack.com/how-i-might-have-hacked-any-microsoft-account"
      },
      {
        "label": "SecurityWeek",
        "href": "https://www.securityweek.com/microsoft-pays-50000-bounty-account-takeover-vulnerability/"
      }
    ]
  },
  {
    "module": "email",
    "name": "Discourse CVE-2019-1020018",
    "when": "2019",
    "text": "Opening the emailed link (GET) signed the user in with no confirmation step",
    "rules": [
      "EMAIL-02"
    ],
    "sources": [
      {
        "label": "NVD",
        "href": "https://nvd.nist.gov/vuln/detail/CVE-2019-1020018"
      },
      {
        "label": "fix commit",
        "href": "https://github.com/discourse/discourse/commit/b8340c6c8e50a71ff1bca9654b9126ca5a84ce9a"
      }
    ]
  },
  {
    "module": "email",
    "name": "Email scanners consuming links",
    "when": "ongoing",
    "text": "Outlook Safe Links and similar scanners \"click\" one-time links; vendors ship scanner detection",
    "rules": [
      "EMAIL-02"
    ],
    "sources": [
      {
        "label": "Stytch",
        "href": "https://stytch.com/docs/multi-tenant-auth/authentication/magic-links/overview"
      },
      {
        "label": "Descope",
        "href": "https://docs.descope.com/flows/use-cases/email-scanner"
      }
    ]
  },
  {
    "module": "email",
    "name": "Ghost CVE-2026-29784",
    "when": "Mar 2026",
    "text": "Emailed codes usable in a different login session from the one that requested them",
    "rules": [
      "EMAIL-03"
    ],
    "sources": [
      {
        "label": "GHSA",
        "href": "https://github.com/TryGhost/Ghost/security/advisories/GHSA-9m84-wc28-w895"
      }
    ]
  },
  {
    "module": "totp",
    "name": "AuthQuake, Microsoft MFA",
    "when": "2024",
    "text": "10 failures per session but unlimited new sessions, with a code valid for ~3 minutes; >50% success after ~70 minutes; no alert to the owner",
    "rules": [
      "TOTP-03",
      "TOTP-04"
    ],
    "sources": [
      {
        "label": "Oasis Security",
        "href": "https://www.oasis.security/blog/oasis-security-research-team-discovers-microsoft-azure-mfa-bypass"
      }
    ]
  },
  {
    "module": "totp",
    "name": "HashiCorp Vault CVE-2025-6014",
    "when": "2025",
    "text": "Used-code cache not normalized, so adding whitespace replayed a used code",
    "rules": [
      "TOTP-02"
    ],
    "sources": [
      {
        "label": "HCSEC-2025-17",
        "href": "https://discuss.hashicorp.com/t/hcsec-2025-17-vault-totp-secrets-engine-code-reuse/76036"
      }
    ]
  },
  {
    "module": "totp",
    "name": "RSA SecurID",
    "when": "2011",
    "text": "Stolen data \"specifically related to\" SecurID was used against Lockheed. RSA never publicly said \"seeds,\" so the TOTP-01 tag is an analogy for a central store of shared secrets.",
    "rules": [
      "TOTP-01"
    ],
    "sources": [
      {
        "label": "EMC 8-K",
        "href": "https://www.sec.gov/Archives/edgar/data/790070/000119312511070159/dex991.htm"
      }
    ]
  },
  {
    "module": "totp",
    "name": "Retool",
    "when": "2023",
    "text": "Google Authenticator cloud sync put the OTP secrets in a Google account; phished code plus a deepfaked voice call; 27 cloud customers affected",
    "rules": [
      "TOTP-01"
    ],
    "sources": [
      {
        "label": "Retool",
        "href": "https://retool.com/blog/mfa-isnt-mfa"
      }
    ]
  },
  {
    "module": "sms",
    "name": "SEC @SECGov on X",
    "when": "Jan 2024",
    "text": "SIM swap, then password reset by SMS; MFA had been disabled since July 2023; the swapper was sentenced to 14 months in May 2025",
    "rules": [
      "SMS-01",
      "SMS-02"
    ],
    "sources": [
      {
        "label": "SEC",
        "href": "https://www.sec.gov/secgov-x-account"
      },
      {
        "label": "DOJ",
        "href": "https://www.justice.gov/opa/pr/alabama-man-sentenced-14-months-connection-securities-and-exchange-commission-x-hack-spiked"
      }
    ]
  },
  {
    "module": "sms",
    "name": "FBI IC3 PSA",
    "when": "2022",
    "text": "1,611 SIM-swap complaints and >$68M in losses in 2021; recommends apps, keys or biometrics over SMS",
    "rules": [
      "SMS-01"
    ],
    "sources": [
      {
        "label": "IC3",
        "href": "https://www.ic3.gov/PSA/2022/PSA220208"
      }
    ]
  },
  {
    "module": "sms",
    "name": "FCC 23-95",
    "when": "Nov 2023",
    "text": "Carriers must authenticate customers before a SIM change or port, notify the customer, and offer a free lock",
    "rules": [
      "SMS-01"
    ],
    "sources": [
      {
        "label": "Federal Register",
        "href": "https://www.govinfo.gov/content/pkg/FR-2023-12-08/html/2023-26338.htm"
      }
    ]
  },
  {
    "module": "sms",
    "name": "Coinbase",
    "when": "March–May 2021",
    "text": "Attackers who already had a customer's email, password, phone number and inbox used a flaw in Coinbase's SMS account recovery to receive the texted code; at least 6,000 customers had funds removed",
    "rules": [
      "SMS-02"
    ],
    "sources": [
      {
        "label": "Coinbase customer notice",
        "href": "https://oag.ca.gov/system/files/09-24-2021%20Customer%20Notification.pdf"
      },
      {
        "label": "BleepingComputer",
        "href": "https://www.bleepingcomputer.com/news/security/hackers-rob-thousands-of-coinbase-customers-using-mfa-flaw/"
      }
    ]
  },
  {
    "module": "sms",
    "name": "O2 Germany SS7",
    "when": "2017",
    "text": "Thieves intercepted banks' texted transaction codes (mTANs) through the phone network's SS7 signalling and emptied accounts; O2-Telefónica confirmed it to Süddeutsche Zeitung. No SIM changed hands, so a SIM-swap check like SMS-01 would never fire",
    "rules": [],
    "sources": [
      {
        "label": "The Register",
        "href": "https://www.theregister.com/2017/05/03/hackers_fire_up_ss7_flaw/"
      }
    ]
  },
  {
    "module": "sms",
    "name": "Jack Dorsey",
    "when": "August 2019",
    "text": "Twitter: \"The phone number associated with the account was compromised due to a security oversight by the mobile provider,\" letting someone post tweets by text message from that number. TechCrunch called it a likely SIM swap",
    "rules": [
      "SMS-01"
    ],
    "sources": [
      {
        "label": "TechCrunch",
        "href": "https://techcrunch.com/2019/08/30/someone-hacked-jack-dorseys-own-twitter-account/"
      }
    ]
  },
  {
    "module": "sms",
    "name": "Twitter SMS 2FA restriction",
    "when": "February 2023",
    "text": "Text-message 2FA limited to paid Twitter Blue accounts from 20 March 2023, because phone-number 2FA was being \"used - and abused - by bad actors\". The owner's separate claim of $60M a year in fake SMS traffic was never documented",
    "rules": [
      "SMS-03"
    ],
    "sources": [
      {
        "label": "Twitter blog (archived)",
        "href": "https://web.archive.org/web/20240105013946/https://blog.twitter.com/en_us/topics/product/2023/an-update-on-two-factor-authentication-using-sms-on-twitter"
      },
      {
        "label": "Twitter blog",
        "href": "https://blog.twitter.com/en_us/topics/product/2023/an-update-on-two-factor-authentication-using-sms-on-twitter"
      }
    ]
  },
  {
    "module": "sms",
    "name": "SMS pumping",
    "when": "reference",
    "text": "Phone-number inputs abused to send OTPs to revenue-sharing numbers",
    "rules": [
      "SMS-03"
    ],
    "sources": [
      {
        "label": "Twilio",
        "href": "https://www.twilio.com/docs/glossary/what-is-sms-pumping-fraud"
      }
    ]
  },
  {
    "module": "relay",
    "name": "Microsoft AiTM-to-BEC",
    "when": "2021–22",
    "text": "Proxy captured the password and session cookie at 10,000+ organizations; payment fraud began within 5 minutes; \"not a vulnerability in MFA\"",
    "rules": [],
    "sources": [
      {
        "label": "Microsoft",
        "href": "https://www.microsoft.com/en-us/security/blog/2022/07/12/from-cookie-theft-to-bec-attackers-use-aitm-phishing-sites-as-entry-point-to-further-financial-fraud/"
      }
    ]
  },
  {
    "module": "relay",
    "name": "0ktapus / Twilio",
    "when": "2022",
    "text": "130+ organizations; 9,931 credentials and 5,441 MFA codes relayed; Twilio then gave FIDO2 tokens to all employees",
    "rules": [],
    "sources": [
      {
        "label": "Group-IB",
        "href": "https://www.group-ib.com/blog/0ktapus/"
      },
      {
        "label": "Twilio",
        "href": "https://www.twilio.com/en-us/blog/august-2022-social-engineering-attack"
      }
    ]
  },
  {
    "module": "relay",
    "name": "Cloudflare",
    "when": "2022",
    "text": "Same campaign style; 3 employees entered credentials; FIDO2 keys blocked the relay; nobody was reprimanded",
    "rules": [],
    "sources": [
      {
        "label": "Cloudflare",
        "href": "https://blog.cloudflare.com/2022-07-sms-phishing-attacks/"
      }
    ]
  },
  {
    "module": "relay",
    "name": "EvilProxy",
    "when": "2023",
    "text": "~120,000 emails; ≥35% of compromised users had MFA; 39% were C-level",
    "rules": [],
    "sources": [
      {
        "label": "Proofpoint",
        "href": "https://www.proofpoint.com/us/blog/email-and-cloud-threats/cloud-account-takeover-campaign-leveraging-evilproxy-targets-top-level"
      }
    ]
  },
  {
    "module": "relay",
    "name": "Tycoon 2FA",
    "when": "2023–26",
    "text": "Accounted for ~62% of the phishing Microsoft blocked by mid-2025; 330 domains seized in March 2026; ~96,000 victims",
    "rules": [],
    "sources": [
      {
        "label": "Microsoft",
        "href": "https://blogs.microsoft.com/on-the-issues/2026/03/04/how-a-global-coalition-disrupted-tycoon/"
      },
      {
        "label": "Sekoia",
        "href": "https://www.sekoia.com/blog/tycoon-2fa-an-in-depth-analysis-of-the-latest-version-of-the-aitm-phishing-kit"
      }
    ]
  },
  {
    "module": "relay",
    "name": "RaccoonO365",
    "when": "2025",
    "text": "Subscription kit that gets past MFA; 338 sites seized; ≥5,000 credentials",
    "rules": [],
    "sources": [
      {
        "label": "Microsoft",
        "href": "https://blogs.microsoft.com/on-the-issues/2025/09/16/microsoft-seizes-338-websites-to-disrupt-rapidly-growing-raccoono365-phishing-service/"
      }
    ]
  },
  {
    "module": "relay",
    "name": "Storm-2372 device-code phishing",
    "when": "2024–25",
    "text": "Victim enters a device code on the genuine sign-in page and the attacker receives the tokens",
    "rules": [],
    "sources": [
      {
        "label": "Microsoft",
        "href": "https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/"
      }
    ]
  },
  {
    "module": "relay",
    "name": "Uber",
    "when": "2022",
    "text": "Repeated push requests until the contractor approved one",
    "rules": [],
    "sources": [
      {
        "label": "Uber",
        "href": "https://www.uber.com/newsroom/security-update/"
      }
    ]
  },
  {
    "module": "relay",
    "name": "Cisco",
    "when": "2022",
    "text": "Voice phishing plus MFA fatigue led to a push acceptance and VPN access",
    "rules": [],
    "sources": [
      {
        "label": "Cisco Talos",
        "href": "https://blog.talosintelligence.com/recent-cyber-attack/"
      }
    ]
  },
  {
    "module": "oidc",
    "name": "Storm-0558",
    "when": "2023",
    "text": "Enterprise mail accepted tokens signed with a consumer MSA key because the libraries did not check key scope; 22 organizations affected. How the key was taken remains unresolved.",
    "rules": [
      "OIDC-05"
    ],
    "sources": [
      {
        "label": "MSRC",
        "href": "https://www.microsoft.com/en-us/msrc/blog/2023/09/results-of-major-technical-investigations-for-storm-0558-key-acquisition"
      }
    ]
  },
  {
    "module": "oidc",
    "name": "nOAuth",
    "when": "2023; 2025 follow-up",
    "text": "Mutable, unverified `email` claim used as the account key; in 2025, 9 of 104 apps tested were still vulnerable",
    "rules": [
      "OIDC-12"
    ],
    "sources": [
      {
        "label": "Descope",
        "href": "https://www.descope.com/blog/post/noauth"
      },
      {
        "label": "MSRC",
        "href": "https://www.microsoft.com/en-us/msrc/blog/2023/06/potential-risk-of-privilege-escalation-in-azure-ad-applications"
      },
      {
        "label": "Semperis",
        "href": "https://www.semperis.com/blog/noauth-abuse-alert-full-account-takeover/"
      }
    ]
  },
  {
    "module": "oidc",
    "name": "Sign in with Apple",
    "when": "2020",
    "text": "Apple's IdP issued a validly signed JWT for any email; $100,000 bounty",
    "rules": [
      "OIDC-12"
    ],
    "sources": [
      {
        "label": "Bhavuk Jain",
        "href": "https://bhavukjain.com/blog/2020/05/30/zeroday-signin-with-apple"
      }
    ]
  },
  {
    "module": "oidc",
    "name": "Booking.com",
    "when": "2022–23",
    "text": "redirect_uri matched on origin only, plus a `response_type` switch, plus account linking by email",
    "rules": [
      "OIDC-01"
    ],
    "sources": [
      {
        "label": "Salt Labs",
        "href": "https://salt.security/blog/traveling-with-oauth-account-takeover-on-booking-com"
      }
    ]
  },
  {
    "module": "oidc",
    "name": "\"Oh-Auth\"",
    "when": "2023",
    "text": "Grammarly, Vidio and Bukalapak accepted access tokens issued to other apps",
    "rules": [
      "OIDC-07"
    ],
    "sources": [
      {
        "label": "Salt Labs",
        "href": "https://salt.security/blog/oh-auth-abusing-oauth-to-take-over-millions-of-accounts"
      }
    ]
  },
  {
    "module": "oidc",
    "name": "Entra actor tokens CVE-2025-55241",
    "when": "2025",
    "text": "Legacy Graph API did not check the token's tenant, so any user in any tenant could be impersonated",
    "rules": [
      "OIDC-06"
    ],
    "sources": [
      {
        "label": "Mollema",
        "href": "https://dirkjanm.io/obtaining-global-admin-in-every-entra-id-tenant-with-actor-tokens/"
      }
    ]
  },
  {
    "module": "oidc",
    "name": "Google re-registered domains",
    "when": "2025",
    "text": "Apps keyed users on `hd` and `email`; 100,000+ defunct-startup domains for sale",
    "rules": [
      "OIDC-12"
    ],
    "sources": [
      {
        "label": "Truffle Security",
        "href": "https://trufflesecurity.com/blog/millions-at-risk-due-to-google-s-oauth-flaw"
      }
    ]
  },
  {
    "module": "oidc",
    "name": "JWT alg=none and key confusion",
    "when": "2015",
    "text": "The token's own header chose the verification algorithm",
    "rules": [
      "OIDC-05"
    ],
    "sources": [
      {
        "label": "Auth0",
        "href": "https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/"
      }
    ]
  },
  {
    "module": "oidc",
    "name": "Psychic Signatures CVE-2022-21449",
    "when": "2022",
    "text": "Java 15–18 accepted an all-zero ECDSA signature (r = s = 0) for any message",
    "rules": [
      "OIDC-05"
    ],
    "sources": [
      {
        "label": "Neil Madden",
        "href": "https://neilmadden.blog/2022/04/19/psychic-signatures-in-java/"
      }
    ]
  },
  {
    "module": "oidc",
    "name": "authentik CVE-2024-23647",
    "when": "2024",
    "text": "PKCE skipped when `code_challenge` was absent, allowing a downgrade",
    "rules": [
      "OIDC-03"
    ],
    "sources": [
      {
        "label": "GHSA",
        "href": "https://github.com/advisories/GHSA-mrx3-gxjx-hjqj"
      }
    ]
  },
  {
    "module": "saml",
    "name": "\"On Breaking SAML\"",
    "when": "2012",
    "text": "11 of 14 frameworks were vulnerable to XML signature wrapping, including Salesforce and Shibboleth",
    "rules": [
      "SAML-02"
    ],
    "sources": [
      {
        "label": "USENIX",
        "href": "https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/somorovsky"
      }
    ]
  },
  {
    "module": "saml",
    "name": "Duo comment injection",
    "when": "2018",
    "text": "`john_doe<!---->.evil` read as `john_doe`; comments ignored by canonicalization; CVE-2017-11427 and related",
    "rules": [
      "SAML-03"
    ],
    "sources": [
      {
        "label": "CERT VU#475445",
        "href": "https://www.kb.cert.org/vuls/id/475445"
      }
    ]
  },
  {
    "module": "saml",
    "name": "ruby-saml CVE-2024-45409 / GitLab",
    "when": "2024",
    "text": "Wrong XPath meant the Response signature was not properly verified; CVSS 9.9; IdP MFA did not mitigate",
    "rules": [
      "SAML-02"
    ],
    "sources": [
      {
        "label": "GHSA",
        "href": "https://github.com/advisories/GHSA-jw9c-mfg7-9rx2"
      },
      {
        "label": "GitLab",
        "href": "https://docs.gitlab.com/releases/patches/patch-release-gitlab-17-3-3-released/"
      }
    ]
  },
  {
    "module": "saml",
    "name": "ruby-saml parser differential",
    "when": "2025",
    "text": "Two XML parsers returned different elements, so the signature covered one structure and the identity came from another",
    "rules": [
      "SAML-02"
    ],
    "sources": [
      {
        "label": "GitHub Security Lab",
        "href": "https://github.blog/security/sign-in-as-anyone-bypassing-saml-sso-authentication-with-parser-differentials/"
      }
    ]
  },
  {
    "module": "saml",
    "name": "\"The Fragile Lock\"",
    "when": "Dec 2025",
    "text": "Attribute pollution, namespace confusion, and \"void canonicalization\" (an empty input with a predictable digest); fixed versions conflict between sources",
    "rules": [
      "SAML-02"
    ],
    "sources": [
      {
        "label": "PortSwigger",
        "href": "https://portswigger.net/research/the-fragile-lock"
      }
    ]
  },
  {
    "module": "saml",
    "name": "xml-crypto CVE-2024-32962",
    "when": "2024",
    "text": "Trusted the certificate carried in the message's `KeyInfo`; CVSS 10",
    "rules": [
      "SAML-07"
    ],
    "sources": [
      {
        "label": "GHSA",
        "href": "https://github.com/advisories/GHSA-2xp3-57p7-qf4v"
      }
    ]
  },
  {
    "module": "saml",
    "name": "Grafana CVE-2026-12704",
    "when": "Sep 2026",
    "text": "Enabling IdP-initiated login turned off InResponseTo checks for all responses, allowing replay",
    "rules": [
      "SAML-04"
    ],
    "sources": [
      {
        "label": "Grafana",
        "href": "https://grafana.com/security/security-advisories/cve-2026-12704/"
      }
    ]
  },
  {
    "module": "saml",
    "name": "authentik CVE-2026-41577",
    "when": "May 2026",
    "text": "`Conditions` ignored, so neither expiry nor audience was checked",
    "rules": [
      "SAML-05"
    ],
    "sources": [
      {
        "label": "GHSA",
        "href": "https://github.com/goauthentik/authentik/security/advisories/GHSA-4v4x-x5pr-8gp2"
      }
    ]
  },
  {
    "module": "saml",
    "name": "Ivanti CVE-2024-22024",
    "when": "2024",
    "text": "XXE in the SAML component, introduced while fixing another SAML bug",
    "rules": [
      "XXE"
    ],
    "sources": [
      {
        "label": "CVE",
        "href": "https://cveawg.mitre.org/api/cve/CVE-2024-22024"
      },
      {
        "label": "SecurityWeek",
        "href": "https://www.securityweek.com/exploitation-of-another-ivanti-vpn-vulnerability-observed/"
      }
    ]
  },
  {
    "module": "saml",
    "name": "Golden SAML in the SolarWinds campaign",
    "when": "2020–21",
    "text": "Forged tokens signed with the ADFS key itself; no SP-side check can catch them",
    "rules": [],
    "sources": [
      {
        "label": "CISA AA21-008A",
        "href": "https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-008a"
      }
    ]
  },
  {
    "module": "passkeys",
    "name": "Google security keys",
    "when": "2016 paper; 2018 statement",
    "text": "Two-year deployment; no confirmed takeovers among 85,000+ employees after keys became mandatory (company statement)",
    "rules": [
      "PK-03"
    ],
    "sources": [
      {
        "label": "Google Research",
        "href": "https://research.google/pubs/security-keys-practical-cryptographic-second-factors-for-the-modern-web/"
      },
      {
        "label": "Krebs",
        "href": "https://krebsonsecurity.com/2018/07/google-security-keys-neutralized-employee-phishing/"
      }
    ]
  },
  {
    "module": "passkeys",
    "name": "Cloudflare",
    "when": "2022",
    "text": "The relay \"could not get past the hard key requirement\" (cross-listed with Relay)",
    "rules": [
      "PK-03"
    ],
    "sources": [
      {
        "label": "Cloudflare",
        "href": "https://blog.cloudflare.com/2022-07-sms-phishing-attacks/"
      }
    ]
  },
  {
    "module": "passkeys",
    "name": "Proofpoint FIDO downgrade",
    "when": "Aug 2025",
    "text": "Spoofed a browser for which Entra offers no FIDO option, forcing a phishable fallback; not yet seen in the wild",
    "rules": [
      "PK-03"
    ],
    "sources": [
      {
        "label": "Proofpoint",
        "href": "https://www.proofpoint.com/us/blog/threat-insight/dont-phish-let-me-down-fido-authentication-downgrade"
      }
    ]
  },
  {
    "module": "passkeys",
    "name": "PoisonSeed claim retracted",
    "when": "Jul 2025",
    "text": "QR relay failed because hybrid sign-in requires physical proximity",
    "rules": [
      "PK-03"
    ],
    "sources": [
      {
        "label": "BleepingComputer",
        "href": "https://www.bleepingcomputer.com/news/security/threat-actors-try-to-downgrade-fido2-mfa-auth-in-poisonseed-phishing-attack/"
      }
    ]
  },
  {
    "module": "passkeys",
    "name": "Titan (2021) / EUCLEAK",
    "when": "2024",
    "text": "Keys cloned through electromagnetic side channels; needs physical access and lab equipment",
    "rules": [
      "PK-05",
      "PK-07"
    ],
    "sources": [
      {
        "label": "NinjaLab Titan",
        "href": "https://ninjalab.io/a-side-journey-to-titan/"
      },
      {
        "label": "NinjaLab EUCLEAK",
        "href": "https://ninjalab.io/eucleak/"
      }
    ]
  },
  {
    "module": "passkeys",
    "name": "WebAuthn4J CVE-2023-45669",
    "when": "2023",
    "text": "Signature counter never saved, so clone detection was silently off",
    "rules": [
      "PK-05"
    ],
    "sources": [
      {
        "label": "GHSA",
        "href": "https://github.com/advisories/GHSA-v9hx-v6vf-g36j"
      }
    ]
  },
  {
    "module": "passkeys",
    "name": "Craft CMS passkey login",
    "when": "2026",
    "text": "Challenge taken from the request body and counter not saved, so captured logins replayed; CVSS 9.1",
    "rules": [
      "PK-04",
      "PK-05"
    ],
    "sources": [
      {
        "label": "GHSA",
        "href": "https://github.com/advisories/GHSA-wg23-69c2-gjc8"
      }
    ]
  },
  {
    "module": "passkeys",
    "name": "Zipline",
    "when": "Jan 2026",
    "text": "Session created from a credential ID without verifying the assertion",
    "rules": [
      "PK-04"
    ],
    "sources": [
      {
        "label": "GHSA",
        "href": "https://github.com/diced/zipline/security/advisories/GHSA-8g3f-425r-35rq"
      }
    ]
  },
  {
    "module": "passkeys",
    "name": "webauthn-lib CVE-2026-30964",
    "when": "2026",
    "text": "Origin check compared hosts only, ignoring scheme and port",
    "rules": [
      "PK-03"
    ],
    "sources": [
      {
        "label": "GHSA",
        "href": "https://github.com/advisories/GHSA-f7pm-6hr8-7ggm"
      }
    ]
  },
  {
    "module": "passkeys",
    "name": "webauthn-framework CVE-2021-38299",
    "when": "2021",
    "text": "User-presence bit not checked (the nearest analog to the UV flag)",
    "rules": [
      "PK-06"
    ],
    "sources": [
      {
        "label": "GHSA",
        "href": "https://github.com/advisories/GHSA-6whf-q6p5-84wg"
      }
    ]
  }
];

/** Splits a case's text into prose and the code spans marked with backticks. */
export const segments = (text: string) => text.split("`").map((part, i) => ({ part, code: i % 2 === 1 }));
