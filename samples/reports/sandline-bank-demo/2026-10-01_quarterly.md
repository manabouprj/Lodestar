# Quarterly Security Risk Report — Sandline Bank (Demo)

**Period:** 2026-07-03 → 2026-10-01 · **Audience:** Board of Directors / Executive Committee · **Industry profile:** Banking · CONFIDENTIAL

## Executive summary

**Security posture: 60.2/100** (+12.9 vs 2026-07-03; appetite 75)

Security posture stands at 60.2/100 (up 12.9 points vs previous period). 20 correlated attack path(s) require immediate action; the most significant is: Known-exploited vulnerability under active attack on internet-facing asset. 28 item(s) need action today and 203 this week, distilled from 942 open signals across 20 security controls. Risk appetite is exceeded for: Security posture score, Endpoint protection coverage, Known-exploited vulns open (CISA KEV), Open attack paths (toxic combos). Estimated financial exposure from open critical attack paths: USD 19.5M - USD 85.6M. 5 decision(s) are requested from leadership below.

## Decisions requested

1. Mandate EDR on all servers; fund replacement of legacy OS that cannot run it
2. Endorse an emergency-change policy: known-exploited vulnerabilities fixed within 72 hours
3. Authorise a 24-hour emergency change window for attack-path remediation
4. Fund fraud-operations capacity or automation to clear alerts within 24 hours
5. Make real-time fraud scoring a go-live condition for every payment channel

## Waiting on people (25)

| When | Decision | Decides |
|---|---|---|
| today | Confirm Microsoft Purview DLP outage, owner and interim cover | CISO, Data Protection lead |
| this week | Fix or formally accept 16 critical finding(s) overdue by more than twice the SLA | Asset owners, CISO (risk acceptance authority) |
| this week | Hold payment and suspend payment rights for h.farouk44@sandlinebank.example (regulatory) | Head of Fraud, Head of Payments Operations, HR / Legal |
| this week | Approve endpoint isolation after phishing compromise of p.khan23@sandlinebank.example | SOC lead |
| this week | Approve joint cyber-fraud response for campaign via sandlinebank-verify-login.example | Head of Fraud, CISO, Customer Operations |
| this week | Approve credential reset and session revocation for privileged account o.costa1@sandlinebank.example | Identity & Access lead, Account owner's manager |

## Key risk indicators vs appetite

| Indicator | Now | Appetite | Change | Status |
|---|---:|---:|---:|---|
| Security posture score | 60.2/100 | ≥ 75/100 | +12.9 | BREACH |
| Endpoint protection coverage | 92.2% | ≥ 98% | +8 | BREACH |
| MFA coverage (workforce) | 98.3% | ≥ 99% | +8.4 | NEAR |
| Privileged accounts under PAM | 90.4% | ≥ 95% | +8.3 | NEAR |
| Critical vulns fixed within SLA | 87.3% | ≥ 90% | +7.8 | NEAR |
| Known-exploited vulns open (CISA KEV) | 3 | ≤ 0 | -2 | BREACH |
| Phishing simulation click rate | 6.2% | ≤ 5% | -4.1 | NEAR |
| Mean time to remediate (critical) | 11.8 days | ≤ 10 days | -8.2 | NEAR |
| Mean time to detect | 3.6 h | ≤ 4 h | -2.3 | WITHIN |
| Sector-targeted vulns open (CERT / ISAC advisories) | 1 | ≤ 0 | -0.9 | NEAR |
| Researcher-reported high/critical flaws past SLA | 1 | ≤ 0 | -0.8 | NEAR |
| Open attack paths (toxic combos) | 20 | ≤ 0 | -14 | BREACH |
| Fraud detected before loss (by value) | 94.4% | ≥ 95% | +7.9 | NEAR |
| Fraud alert backlog (oldest untriaged) | 31 h | ≤ 24 h | -26.6 | BREACH |
| Payment channels under real-time fraud scoring | 86.4% | ≥ 100% | +8.5 | BREACH |
| Phishing site takedown time | 29 h | ≤ 24 h | -25.2 | NEAR |
| Internet-facing critical exposures | 10 | ≤ 0 | -8 | BREACH |

## Attack paths (10)

- **Known-exploited vulnerability under active attack on internet-facing asset** (critical, score 100.0) — Internet banking gateway (Citrix ADC) - Core banking. An internet-facing system has a CISA-KEV vulnerability AND perimeter/SOC telemetry shows attack traffic against it. *Action:* Emergency patch or isolate within 24h; apply WAF/IPS virtual patch immediately; hunt for compromise.
- **Sensitive data exposed in public cloud storage** (critical, score 100.0) — Object storage: customer-docs-archive - Core banking. A cloud storage resource is publicly accessible AND DLP classification shows it holds sensitive data. *Action:* Remove public access now, review access logs for exfiltration, assess breach-notification obligations.
- **Exploitable application flaw not shielded by WAF** (high, score 100.0) — Internet & mobile banking. A high/critical application vulnerability exists AND the application is unprotected or in detect-only WAF mode. *Action:* Switch WAF to blocking with a virtual patch rule; fast-track the code fix through the release pipeline.
- **Ransomware blast radius: crown jewel without immutable backup** (high, score 100.0) — Core banking server 1. A critical system has no immutable backup AND has active threats or exploitable vulnerabilities. *Action:* Enable immutable/air-gapped backup and run a restore test this week; remediate the exposure.
- **Cyber-enabled fraud: lookalike phishing driving customer account takeover** (critical, score 100.0) — sandlinebank-verify-login.example. A live lookalike domain is harvesting credentials AND the fraud engine sees account takeover from sessions referred by that domain - cyber and fraud teams are looking at the same campaign. *Action:* Joint cyber-fraud response: takedown + block the domain, step-up authentication and payment holds for affected accounts, customer notification.
- **Compromised employee credentials linked to anomalous payment** (critical, score 100.0) — h.farouk44@sandlinebank.example. An employee's credentials are exposed or used riskily AND the same identity approved an anomalous payment - insider fraud or account misuse. *Action:* Hold or recall the payment, suspend the employee's payment rights, reset credentials, preserve evidence.
- **Bot-driven account takeover on a customer channel** (high, score 100.0) — Internet & mobile banking. Credential stuffing against a customer-facing login AND confirmed account-takeover activity on the same channel. *Action:* Turn on bot management and device-bound step-up for the login; reset affected customer credentials.
- **Researcher-reported flaw already being probed by attackers** (critical, score 100.0) — Internet & mobile banking. A bug-bounty researcher reported a high/critical flaw on this asset AND perimeter or SOC telemetry shows attack traffic against it - the window between private disclosure and exploitation is closing. *Action:* Emergency fix or virtual patch now; ask the researcher to retest; review logs for prior exploitation.
- **Sector-targeted vulnerability present in our estate** (critical, score 100.0) — CVE-2023-4966 on Internet banking gateway (Citrix ADC). A national CERT / ISAC / vendor advisory reports this vulnerability being targeted at organisations in our sector AND our scanners find it in our estate. *Action:* Treat as emergency change: patch or mitigate per advisory, hunt for the advisory's indicators, report status to the CERT/ISAC.
- **Privileged account takeover risk** (critical, score 93.1) — o.costa1@sandlinebank.example. A privileged identity shows risky sign-in behaviour AND sits outside PAM controls (unvaulted / standing privilege). *Action:* Force credential reset, revoke sessions, onboard account to PAM vault with JIT access today.

## Indicative financial exposure

Open attack paths: **USD 19.5M - USD 85.6M** (risk-weighted). Indicative FAIR-style range: likelihood (from LODESTAR score) x impact (vertical downtime cost, record cost and regulatory exposure). For prioritisation, not actuarial use.


## External reports & intelligence

- Bug bounty: 10 open researcher report(s)
  - [critical] SSRF in partner API exposes cloud instance metadata credentials
  - [high] IDOR exposes other customers' statements via account id
  - [high] Exposed admin panel on legacy staging host
  - [medium] Missing rate limit on OTP endpoint
  - [medium] Subdomain takeover candidate
- Threat intelligence: 20 ingested, 2 relevant, 1 sighted
  - TLP:AMBER TLP:AMBER - Active exploitation of CVE-2023-4966 against financial services organisations (National CERT advisory (e-mail))
  - TLP:AMBER IOC from Sector ISAC (TAXII) sighted in our telemetry: Campaign targeting financial services sector: staged loader via fake software updates (Sector ISAC (TAXII))

## Control effectiveness

| Control | Product | Coverage | Effectiveness | Status |
|---|---|---:|---:|---|
| AI Security & Governance | Prompt Security | 56.4% | 72 | degraded |
| Dynamic Application Security Testing | Invicti | 64.5% | 76.4 | degraded |
| Data Loss Prevention | Microsoft Purview DLP | 85.2% | 79.5 | stale |
| Bug Bounty & Vulnerability Disclosure | HackerOne | 72.8% | 80 | healthy |
| Static Application Security Testing | Checkmarx One | 74% | 81.7 | healthy |

## Framework readiness

| Framework | Mapped | At risk | Readiness |
|---|---:|---:|---:|
| NIST CSF 2.0 | 19 | 8 | 43.2% |
| ISO/IEC 27001:2022 | 18 | 4 | 53.3% |
| PCI DSS v4.0.1 | 14 | 5 | 45.7% |

---
*Generated by LODESTAR · data trust score 90.0/100 · narrative engine: template*