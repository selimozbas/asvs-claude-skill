---
name: owasp-application-security-verification-standard
description: Use when reviewing code, a diff, an API, or an architecture against OWASP ASVS 5.0, when asked for an ASVS compliance check, gap analysis, or Level 1/2/3 checklist, when citing ASVS requirement IDs (e.g. 8.2.2, v5.0.0-6.2.1), or when implementing authentication, sessions, authorization, JWT/OAuth/OIDC, cryptography, file upload, input handling, security headers, logging, or secrets management and the user wants it ASVS-aligned.
---

# OWASP Application Security Verification Standard (ASVS) 5.0

## Overview

OWASP Application Security Verification Standard 5.0.0 (May 2025) has 345 requirements in 17 chapters (V1–V17), each tagged Level 1, 2 or 3. The full official text of every chapter is bundled in `references/`.

**Core principle:** cite only requirement IDs you have looked up in `references/` during this task. ASVS 5.0 renumbered everything relative to 4.0.3, and IDs recalled from memory are often from 4.0 or slightly off (e.g. citing 9.1.3, which is about trusted *key sources*, for a *weak key*).

## Levels

| Level | Meaning | Use for |
| --- | --- | --- |
| L1 | 70 reqs. First layer of defense against common attacks; not necessarily verifiable black-box | Every application; minimum starting point |
| L2 | +183 reqs (253 total). Less common attacks, stronger protections | What most applications should strive for — default target |
| L3 | +92 reqs (345 total). Defense in depth, hard-to-implement controls | Apps that must show the highest assurance (e.g. online banking) |

Levels are cumulative: "L2 compliant" means all L1 and L2 requirements. If the user gives no target, use **L2** and say so.

## Workflow

1. **Scope.** Determine target level and which chapters apply. Skip chapters for tech that is absent (no WebRTC → skip V17; no OAuth/OIDC at all → skip V10). Within V10, keep only the roles the app plays: V10.1 always; V10.2 OAuth client; V10.3 API accepting access tokens; V10.5 OIDC login (plus V10.2); V10.4 and V10.7 only for an authorization server; V10.6 only for an OpenID Provider (plus V10.4).
2. **Read the code** and note each security-relevant behavior with file:line.
3. **Map each behavior to requirements** using the Quick Map below as a starting point, then confirm the exact wording and level with the lookup script. Paths in this skill are relative to this skill's base directory (where this SKILL.md lives, usually not the current working directory), so call the script by its full path:
   ```bash
   python3 <skill-dir>/scripts/asvs_lookup.py --id 8.2.2 --id 9.1.2      # exact requirements
   python3 <skill-dir>/scripts/asvs_lookup.py --grep redirect --grep ssrf # keyword search (OR)
   python3 <skill-dir>/scripts/asvs_lookup.py --chapter 6 --level 2      # chapter checklist up to a level
   python3 <skill-dir>/scripts/asvs_lookup.py --section 3.4              # one section
   python3 <skill-dir>/scripts/asvs_lookup.py --level 1 --format csv     # full checklist export
   ```
   An ID that does not exist is reported on stderr with exit status 1 — drop it rather than citing it. For the surrounding context of a section (control objective, notes, references), read the chapter file in `references/`.
4. **Check the relevant chapter checklists for gaps**, not just the bugs you spotted: missing controls (no rate limiting, no security logging, no CSP) are findings too. For a typical web app or API, the highest-yield sections are 1.2, 3.3–3.5, 5.2–5.3, 6.3, 7.2–7.4, 8.2, 9.1–9.2, 11.4, 13.3, 15.3 and 16.3 — check those first with `--section`, then the rest of the in-scope chapters. Pass several `--id`/`--section` flags in one call rather than one call each.
5. **Report** in the format below.

## Chapter Map

| Chapter | File | Covers |
| --- | --- | --- |
| V1 Encoding and Sanitization | `references/v1-encoding-and-sanitization.md` | Injection (SQL, OS, LDAP, XPath), output encoding/XSS, sanitization, SSRF, eval, XXE, deserialization, memory safety |
| V2 Validation and Business Logic | `references/v2-validation-and-business-logic.md` | Input validation, business flow order, limits, transactions, race conditions, anti-automation |
| V3 Web Frontend Security | `references/v3-web-frontend-security.md` | Cookies, HSTS, CSP, CORS, CSRF, framing, redirects, browser-side storage, SRI |
| V4 API and Web Service | `references/v4-api-and-web-service.md` | Content-Type, HTTP request smuggling, GraphQL, WebSockets |
| V5 File Handling | `references/v5-file-handling.md` | Upload size/type, path traversal, zip bombs/zip slip, serving files |
| V6 Authentication | `references/v6-authentication.md` | Password policy, brute force, default accounts, MFA, OTP, recovery, IdP |
| V7 Session Management | `references/v7-session-management.md` | Session tokens, rotation, timeouts, logout, termination |
| V8 Authorization | `references/v8-authorization.md` | Function/data/field-level access, IDOR/BOLA/BOPLA, multi-tenant |
| V9 Self-contained Tokens | `references/v9-self-contained-tokens.md` | JWT signature, algorithm allowlist, key sources, exp/nbf, audience |
| V10 OAuth and OIDC | `references/v10-oauth-and-oidc.md` | Client, resource server, authorization server, OP and RP requirements, PKCE, redirect URIs |
| V11 Cryptography | `references/v11-cryptography.md` + `references/appendix-c-cryptography.md` | Approved algorithms, modes, hashing, password storage, randomness, key management |
| V12 Secure Communication | `references/v12-secure-communication.md` | TLS versions, certificates, internal service TLS |
| V13 Configuration | `references/v13-configuration.md` | Backend auth between services, secrets management, debug mode, information leakage |
| V14 Data Protection | `references/v14-data-protection.md` | Sensitive data classification, data in URLs, caching, client storage |
| V15 Secure Coding and Architecture | `references/v15-secure-coding-and-architecture.md` | Dependencies/SBOM, mass assignment, excessive data exposure, concurrency |
| V16 Security Logging and Error Handling | `references/v16-security-logging-and-error-handling.md` | Security event logging, log injection, log protection, error messages, fail-secure |
| V17 WebRTC | `references/v17-webrtc.md` | TURN, media, signaling servers |

`references/what-is-the-asvs.md` explains levels, scope and how to apply the standard.

## Quick Map: Code Pattern → Requirement

Starting points only. Confirm with `asvs_lookup.py` before citing.

| Code pattern | Requirement(s) |
| --- | --- |
| String-built SQL/NoSQL query | 1.2.4 (L1) |
| `shell=True` / string-built OS command | 1.2.5 (L1) |
| Untrusted data in HTML/JS/JSON without encoding | 1.2.1, 1.2.3 (L1); 3.2.2 (L1) for DOM sinks |
| `eval`, SpEL, template from user input | 1.3.2 (L1) |
| Server fetches a user-supplied URL | 1.3.6 (L2); 13.2.4–13.2.5 (L2); 15.3.2 (L2) |
| XML parser with external entities | 1.5.1 (L1) |
| `pickle`/`ObjectInputStream`/unsafe deserialization | 1.5.2 (L2) |
| User-controlled file path / filename | 5.3.2 (L1); 5.3.3 (L3) for archives |
| Upload without size/type/content check | 5.2.1, 5.2.2 (L1); 5.2.3 (L2) archives |
| No rate limiting / lockout on login | 6.1.1, 6.3.1 (L1) |
| Password rules: max length, composition rules, truncation | 6.2.1–6.2.8 (L1) |
| Different error for bad user vs bad password | 6.3.8 (L3) |
| MD5/SHA1 anywhere cryptographic | 11.4.1 (L1) |
| Passwords hashed without argon2id/scrypt/bcrypt/PBKDF2 | 11.4.2 (L2) |
| ECB mode, unauthenticated encryption, weak cipher | 11.3.1, 11.3.2 (L1) |
| `Math.random`/`random` for tokens or IDs | 7.2.3 (L1) for session tokens; 11.5.1 (L2) |
| Session not rotated at login | 7.2.4 (L1) |
| Logout doesn't invalidate server-side session | 7.4.1 (L1) |
| No inactivity / absolute session timeout | 7.3.1, 7.3.2 (L2) |
| Object fetched by ID without ownership check (IDOR) | 8.2.2 (L1) |
| Endpoint missing role/permission check | 8.2.1 (L1) |
| Authorization only in frontend | 8.3.1 (L1) |
| Client can set fields it shouldn't (mass assignment) | 15.3.3 (L2); 8.2.3 (L2) |
| API returns whole object incl. internal fields | 15.3.1 (L1) |
| JWT signature not verified | 9.1.1 (L1) |
| JWT `alg` not pinned / `none` allowed | 9.1.2 (L1) |
| JWT `jku`/`x5u`/`jwk` header trusted | 9.1.3 (L1) |
| `exp`/`nbf` not checked | 9.2.1 (L1) |
| JWT audience not checked | 9.2.3, 9.2.4 (L2) |
| Weak / guessable signing key | 11.2.3 (L2); 13.3.1 (L2) |
| No logout, or signed-cookie sessions that can't be revoked | 7.4.1 (L1); 7.4.4 (L2) |
| Expensive endpoint (conversion, export, email) with no throttling | 2.4.1 (L2) |
| User input echoed in an error response | 1.2.1 (L1) |
| Hardcoded secret, API key, password in code/config | 13.3.1 (L2) |
| Default credentials for services/DBs | 6.3.2 (L1); 13.2.3 (L2) |
| Debug mode / stack traces in production | 13.4.2 (L2); 16.5.1 (L2) |
| `.git` served by web server | 13.4.1 (L1) |
| Secrets or tokens in URL/query string | 14.2.1 (L1) |
| Cookie without Secure / `__Host-` prefix | 3.3.1 (L1); 3.3.3 (L2) |
| Session cookie without HttpOnly / SameSite | 3.3.4, 3.3.2 (L2) |
| No HSTS | 3.4.1 (L1) |
| No CSP / no frame-ancestors | 3.4.3, 3.4.6 (L2) |
| CORS reflects arbitrary Origin | 3.4.2 (L1) |
| State-changing request without CSRF defense | 3.5.1–3.5.3 (L1) |
| Open redirect (`?next=`, `?returnUrl=`) | 3.7.2 (L2) |
| Wrong/missing Content-Type | 4.1.1 (L1) |
| `ws://` instead of `wss://` | 4.4.1 (L1) |
| GraphQL without depth/cost limits; introspection on | 4.3.1, 4.3.2 (L2) |
| Plain HTTP or TLS < 1.2 | 12.1.1, 12.2.1 (L1) |
| No logging of auth events / authz failures | 16.3.1, 16.3.2 (L2) |
| User input written raw to logs | 16.4.1 (L2) |
| Passwords/tokens written to logs | 16.2.5 (L2) |
| Exception path that fails open | 16.5.3 (L2) |
| Vulnerable/outdated dependency | 15.2.1 (L1) |
| Authorization server: redirect URI not exact-match | 10.4.1 (L1) |
| OAuth client without PKCE / state | 10.2.1 (L2); search `--grep PKCE` |

## Report Format

Produce the report in this shape:

1. **Scope line** — target level, files reviewed, chapters in scope, chapters skipped and why.
2. **Findings table**, most severe first:

   | # | Requirement | L | Location | Finding | Fix |
   | --- | --- | :-: | --- | --- | --- |
   | 1 | v5.0.0-1.2.4 | 1 | app.py:11 | f-string SQL with `username` | Parameterized query |

   Use the `v5.0.0-<id>` form in the table so citations stay unambiguous across ASVS versions. One requirement per row; if one line of code breaks several requirements, give each its own row.

   Classification rules:
   - **Insecure framework default** that the code does not override (e.g. Flask `SESSION_COOKIE_SECURE=False`, missing `SameSite`) → a finding, located at the app/config setup line.
   - **Requirement above the target level** → include only if it is clearly violated, with `L` set to its real level and "(above target)" in the Finding column. It does not count toward the verdict.
   - **Requirement that can't be evaluated because the whole control is missing** (e.g. log-injection encoding when there is no logging) → not a separate finding; mention it in the Fix of the finding for the missing control.
3. **Not verifiable from code** — requirements in scope that depend on deployment, infrastructure or documentation (TLS config, HSTS at the proxy, secrets vault, documented policies like 6.1.1, 8.1.1, 15.1.1). List the IDs so the user can check them.
4. **Verdict** — whether the target level is met; if not, the failing requirement IDs grouped by level (lowest first), each ID counted once.

When the user asks for a fix rather than a review, implement it and name the requirement(s) it satisfies.

## Common Mistakes

| Mistake | Correction |
| --- | --- |
| Citing ASVS 4.0.3 IDs (e.g. V2.1.1 for password length, V4 for access control) | 5.0 numbering differs: passwords are V6.2, authorization is V8. Always look up |
| Marking "(?)" on an ID and citing it anyway | Look it up; the script answers in under a second |
| Only reporting bugs you spotted | Walk the in-scope chapter checklist at the target level to find missing controls |
| Treating documentation requirements as "N/A" | Many L1/L2 reqs (6.1.1, 8.1.1, 2.1.1, 15.1.1) require *documented* policies — list them under "Not verifiable from code" |
| Claiming L2 compliance after checking only L2-tagged items | Levels are cumulative; L2 includes all L1 |
| Pasting long requirement text | Short paraphrase plus ID; the user can look up the full text |

## Source and License

Requirement text in `references/` is the unmodified OWASP ASVS 5.0.0 text (tag `v5.0.0` of github.com/OWASP/ASVS; only the file names were changed), © OWASP Foundation, licensed CC BY-SA 4.0.
