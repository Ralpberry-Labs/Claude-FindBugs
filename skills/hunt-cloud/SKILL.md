---
name: hunt-cloud
description: Hunt for Cloud storage & metadata exposure (cloud misconfiguration, S3 bucket, GCS, Azure blob, IMDS, Firebase). Use when testing a target for this class, triaging a candidate, or deciding severity. Covers detection signals, a safe non-destructive confirmation method, CVSS/VRT, remediation and primary references.
---

# Hunt: Cloud storage & metadata exposure

> Public buckets, open databases, or reachable instance-metadata credentials.

**OWASP Top 10:2025** A01:2025, A02:2025 · **WSTG** WSTG-CONF-11 · **CWE** [CWE-284](https://cwe.mitre.org/data/definitions/284.html), [CWE-732](https://cwe.mitre.org/data/definitions/732.html), [CWE-200](https://cwe.mitre.org/data/definitions/200.html)
Typical severity **CVSS 5.3–9.8** · Bugcrowd VRT baseline **P2**.
Reference CVSS vector for an impactful instance: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N` (adjust every metric to what you actually prove — `cfb cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N' --explain`).

## Where it lives

Parameters that often carry it: — (not parameter-driven; see signals).
Paths/features worth checking: — (any feature matching the signals).

Run `cfb classify <url>` on a candidate endpoint — it raises this class with the reasons, and `cfb kb cloud` prints this methodology on demand.

## Detection signals

- S3 / GCS / Azure Blob listing enabled or writable
- Firebase rules allowing unauthenticated read/write
- IMDSv1 reachable via SSRF (169.254.169.254)
- exposed Elasticsearch / Kibana / Mongo / Redis without auth

## Confirm it safely

List object names only to prove exposure; do not download customer files. For write access, upload one harmless uniquely named file and delete it.

**Non-negotiable:** stay in scope (`cfb scope check <url>`), stay within the engagement's rate limit, and never run a destructive or high-volume proof of concept. For any access-control or account bug, use two test accounts **you own** — never a real user's data.

## Raise the impact

On its own this is **P2**. It commonly escalates into `secrets-exposure`, `rce`. Run `cfb chain cloud` to see the documented chains and their outcomes before you decide severity.

## Remediation (for the report)

Block public access at the account level; least-privilege IAM; enforce IMDSv2; authentication on every data store; continuous CSPM.

## Before you report

1. `cfb new cloud -o findings/<name>.md` — a pre-filled template with the right CVSS default and remediation.
2. Fill in numbered reproduction steps, the raw request/response, and concrete (non-speculative) impact.
3. `cfb triage findings/<name>.md` — do not submit anything that is not **SUBMIT**.
4. `cfb report findings/<name>.md -p <platform>`.

## References

- [OWASP WSTG — Test Cloud Storage](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/11-Test_Cloud_Storage)
- [AWS — Use IMDSv2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html)
