# Annotated bibliography

Claude-FindBugs' methodology and standards mapping are grounded in primary
sources. This is the reading behind the knowledge base (`findbugs/kb.py`), the
rule pack, the triage gate and the skills. Where a vulnerability class cites a
landmark paper or talk, it appears both here and in `cfb kb <class>`.

## Standards & frameworks

- **OWASP Top 10:2025** — the current edition. Access control stays #1; SSRF is
  folded into Broken Access Control; two new categories appear: *Software Supply
  Chain Failures* (A03) and *Mishandling of Exceptional Conditions* (A10).
  <https://owasp.org/Top10/>
- **OWASP API Security Top 10:2023** — BOLA (API1), Broken Authentication (API2),
  BOPLA (API3), Unrestricted Resource Consumption (API4), BFLA (API5), and more.
  <https://owasp.org/API-Security/>
- **OWASP Top 10 for LLM Applications 2025** — prompt injection (LLM01), insecure
  output handling, excessive agency (LLM06), and related AI-era risks.
  <https://genai.owasp.org/llm-top-10/>
- **OWASP Web Security Testing Guide v4.2** — the test-category taxonomy
  (WSTG-INFO/CONF/IDNT/ATHN/ATHZ/SESS/INPV/ERRH/CRYP/BUSL/CLNT/APIT) used throughout.
  <https://owasp.org/www-project-web-security-testing-guide/>
- **OWASP ASVS 5.0** — verification levels L1–L3. <https://owasp.org/www-project-application-security-verification-standard/>
- **MITRE CWE** and the **CWE Top 25 (2025)** — every class maps to CWE IDs.
  <https://cwe.mitre.org/top25/>
- **FIRST CVSS v3.1** (exact base-score implementation) and **CVSS v4.0** (vector
  validation). <https://www.first.org/cvss/>
- **Bugcrowd Vulnerability Rating Taxonomy (VRT)** — P1–P5 baselines.
  <https://bugcrowd.com/vrt>
- **NIST SP 800-115** — Technical Guide to Information Security Testing and
  Assessment (the phased methodology). <https://csrc.nist.gov/pubs/sp/800/115/final>
- **MITRE ATT&CK** (Enterprise) — adversary tactics/techniques reference.
  <https://attack.mitre.org/>
- **PTES** — Penetration Testing Execution Standard. <http://www.pentest-standard.org/>

## Landmark research, by class

- **SQL injection** — Halfond, Viegas & Orso, *A Classification of SQL-Injection
  Attacks and Countermeasures*, ISSSE 2006.
- **DOM-based XSS** — Lekies, Stock & Johns, *25 Million Flows Later: Large-scale
  Detection of DOM-based XSS*, ACM CCS 2013. CSP: Weichselbaum et al., *CSP Is
  Dead, Long Live CSP!*, ACM CCS 2016.
- **SSTI** — James Kettle, *Server-Side Template Injection: RCE for the Modern Web
  App*, Black Hat USA 2015.
- **Insecure deserialization** — Frohoff & Lawrence, *Marshalling Pickles*,
  AppSecCali 2015 (the ysoserial gadget-chain work).
- **SSRF** — Orange Tsai, *A New Era of SSRF: Exploiting URL Parsers in Trending
  Programming Languages*, Black Hat USA 2017.
- **HTTP request smuggling** — James Kettle, *HTTP Desync Attacks: Request
  Smuggling Reborn*, Black Hat USA 2019; *HTTP/1.1 Must Die*, Black Hat USA 2025.
  Origin: Linhart et al., Watchfire whitepaper, 2005.
- **Web cache poisoning** — James Kettle, *Practical Web Cache Poisoning*, Black Hat
  USA 2018; *Web Cache Entanglement*, 2020. Cache deception: Omer Gil, Black Hat
  USA 2017; Mirheidari et al., *Cached and Confused*, USENIX Security 2020.
- **Race conditions** — James Kettle, *Smashing the State Machine*, Black Hat USA 2023.
- **CSRF** — Barth, Jackson & Mitchell, *Robust Defenses for Cross-Site Request
  Forgery*, ACM CCS 2008.
- **CORS** — James Kettle, *Exploiting CORS Misconfigurations for Bitcoins and
  Bounties*, AppSec USA 2016.
- **Prototype pollution** — Olivier Arteau, NorthSec 2018; Shcherbakov, Balliu &
  Staicu, *Silent Spring: Prototype Pollution Leads to RCE in Node.js*, USENIX
  Security 2023.
- **OAuth/OIDC** — Michael Stepankin, *Hidden OAuth Attack Vectors*, 2021; RFC 9700
  (OAuth 2.0 Security BCP); RFC 8725 (JWT BCP).
- **SAML** — Somorovsky et al., *On Breaking SAML: Be Whoever You Want to Be*,
  USENIX Security 2012.
- **Account pre-hijacking** — Sudhodanan & Paverd, USENIX Security 2022.
- **Secret leakage** — Meli, McNiece & Reaves, *How Bad Can It Git?*, NDSS 2019.
- **Supply chain** — Alex Birsan, *Dependency Confusion*, 2021; Ladisa et al.,
  *SoK: Taxonomy of Attacks on OSS Supply Chains*, IEEE S&P 2023.
- **Subdomain takeover** — Liu, Hao, Wang & Wang, *All Your DNS Records Point to
  Us*, ACM CCS 2016; community fingerprints: `can-i-take-over-xyz`.
- **LLM prompt injection** — Greshake et al., *Not What You've Signed Up For*
  (indirect prompt injection), AISec 2023; Perez & Ribeiro, *Ignore Previous
  Prompt*, 2022. Agents: Debenedetti et al., *AgentDojo*, NeurIPS 2024.

## Hands-on learning

Every class here has a free, legal lab at the **PortSwigger Web Security Academy**
(<https://portswigger.net/web-security>). For offline practice, `cfb lab serve`
runs a safe deliberately-vulnerable target on localhost.

> Full URLs for each reference are attached to the corresponding class — run
> `cfb kb <class>` or read `findbugs/kbdata/`.
