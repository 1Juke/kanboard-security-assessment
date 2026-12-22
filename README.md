```
    __ __            __                         __
   / //_/___ _____  / /_  ____  ____ __________/ /
  / ,< / __ `/ __ \/ __ \/ __ \/ __ `/ ___/ __  /
 / /| / /_/ / / / / /_/ / /_/ / /_/ / /  / /_/ /
/_/ |_\__,_/_/ /_/_.___/\____/\__,_/_/   \__,_/

          Web Application Security Assessment
```

# Kanboard Security Assessment

Authenticated web application security assessment of a self-hosted Kanboard v1.2.49 instance.

| | |
|---|---|
| **Target** | Kanboard v1.2.49 (self-hosted, official Docker image) |
| **Assessment type** | Authenticated web application security assessment |
| **Methodology** | OWASP Web Security Testing Guide (WSTG) |
| **Environment** | Isolated local test instance (`localhost`), assessor-owned |
| **Assessor** | Juho Hautala |
| **Date** | December 2026 |

> **Scope and ethics.** This assessment was performed by the author against their own isolated, locally-hosted Kanboard instance, created solely for security research and portfolio purposes. No production, third-party, or shared systems were tested. All testing was non-destructive and carried out with full authorization over the target.

## Executive summary

This report documents a security assessment of Kanboard v1.2.49, an open-source project management application, performed against a self-hosted test instance. The assessment focused on access control and security configuration, following the OWASP Web Security Testing Guide.

One high-severity access-control vulnerability was reproduced. It is a publicly known issue (CVE-2026-58660), not a new discovery: an authenticated low-privilege user can modify tasks in projects they are not a member of, because of missing object-level authorization on the board's task-move endpoint. The flaw was demonstrated end to end, including real impact, as a victim project's task was made to disappear from its board by an unauthorized user.

A second, low-severity finding covers minor security-configuration issues (web server software disclosure and a missing cookie attribute). The application's baseline posture was otherwise sound: key security headers were present and the session cookie was `HttpOnly`.

The assessment also verified that a closely related access-control vector (duplicating a task into an unauthorized project) was properly protected. This is documented as a verified control, for completeness and transparency.

### Findings summary

| # | Finding | Severity |
|---|---------|----------|
| 1 | Broken object-level authorization in board task-move (IDOR) | High |
| 2 | Security misconfiguration (server software disclosure, cookie hardening) | Low |

## Scope and methodology

**Target.** A single self-hosted instance of Kanboard v1.2.49, deployed via the official Docker image and accessed at `http://localhost:8080`. Kanboard is a multi-user application built around projects, tasks, and per-project roles. Each task has a unique integer identifier that is sequential across the whole instance, not per project.

**Approach.** Authenticated testing from the perspective of a low-privilege user. Two regular (non-administrator) users were created, `alice` and `bob`, each a member of a single, separate project (Project A and Project B respectively). This models a realistic tenant-isolation scenario: a user should not be able to read or affect data in projects they do not belong to.

**Focus areas (OWASP WSTG).**
- Authorization testing, in particular Insecure Direct Object References (IDOR) and object-level access control.
- Security configuration review: HTTP security headers, information disclosure, and cookie attributes.

**Tooling.** Burp Suite (intercepting proxy and Repeater) for request capture and manipulation; `headercheck`, a custom tool written by the author, together with browser developer tools, for the configuration review.

## Findings

### Finding 1 - Broken object-level authorization in the board "save" endpoint (IDOR)

**Severity:** High (CVSS 3.1: 8.1 / AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H)  
**References:** CVE-2026-58660; WSTG-v42-ATHZ-04; CWE-639 (Authorization Bypass Through User-Controlled Key)  
**Affected component:** `BoardAjaxController`, `save` action

**Description.**
The board drag-and-drop feature lets a user move a task between columns. The request authorizes the caller based on a `project_id` supplied in the request, but does not verify that the supplied `task_id` actually belongs to that project. Because task identifiers are sequential integers shared across the whole instance, a user can reference another project's task and have the server act on it.

**Steps to reproduce.**
1. `alice` is a member of Project A only. Project B (containing task #3) is owned by `bob` and is not shared with `alice`.
2. Logged in as `alice`, moving one of her own tasks produces the request:
   `POST /?controller=BoardAjaxController&action=save&project_id=1`
   with JSON body `{"task_id":"1","src_column_id":"1","dst_column_id":"2", ...}`.
3. The request is replayed with `task_id` changed to `3` (a Project B task), keeping `project_id=1`.
4. The server responds `201 Created`.

**Evidence.**
- The modified request (task #3, under `alice`'s session) returned `201 Created`.
- Project B's board, viewed afterwards as its owner `bob`, no longer showed task #3. It had been moved to a column and swimlane belonging to Project A, effectively removing it from its own project's board.
- A notable inconsistency confirms the root cause: `GET /board/2` as `alice` correctly returns "Access Forbidden" (read access is enforced), while the `save` endpoint did not enforce the same authorization on write.

![Modified request referencing task #3 returns 201 Created](finding1-idor-request.png)

![Task #3 removed from Project B's board, viewed as its owner](finding1-impact.png)

**Impact.**
Any authenticated user can move, modify, or disrupt tasks in projects they have no access to. This breaks project isolation and allows unauthorized modification and loss of integrity and availability of other teams' data. In testing, a non-member caused another project's task to disappear from its board.

**Remediation.**
- Enforce object-level authorization in the `save` action: verify that the supplied `task_id` belongs to a project the authenticated user is authorized for, not only that the user holds a role on the supplied `project_id`.
- Upgrade to a release that includes the fix for this issue. It was fixed upstream in commit 564cc30; Kanboard was vulnerable through v1.2.52.
- As a general principle, never trust client-supplied object identifiers. Re-check ownership and scope server-side for every referenced object.

### Finding 2 - Security misconfiguration

**Severity:** Low  
**References:** WSTG-v42-INFO-02 (Fingerprint Web Server); WSTG-v42-SESS-02 (Cookies Attributes); CWE-200 (Exposure of Sensitive Information); CWE-1275 (Sensitive Cookie with Improper SameSite Attribute)

**Description and evidence.**
- **Web server disclosure.** All HTTP responses include a `Server: nginx` header, disclosing the web server software in use. No version number is exposed, which limits the impact.
- **Cookie `SameSite` attribute not set.** The session cookie (`KB_SID`) and the remember-me cookie (`KB_RM`) do not set an explicit `SameSite` attribute. The application already uses anti-CSRF tokens, so the practical CSRF risk is low; setting `SameSite` explicitly is defense in depth.

The custom `headercheck` tool (v1.1) produced the following result against the target:

```
=== Security header check ===
Target: http://localhost:8080
Redirected to: http://localhost:8080/login
Status: 200

Security headers:
[OK]      Content-Security-Policy
[OK]      X-Frame-Options
[OK]      X-Content-Type-Options

Informational headers:
[LEAK]    Server: nginx

Cookie flags:
[WEAK]    KB_SID: missing Secure
[WEAK]    KB_SID: missing SameSite

3 issues found.
```

The tool also flags the missing `Secure` attribute. The test instance runs over plain HTTP, so this is covered under remediation and not counted as a finding. The tool does not log in, so the remember-me cookie `KB_RM` does not appear in its output.

**Positive observations (controls working as intended).**
- `Content-Security-Policy`, `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff` are present.
- `HttpOnly` is set on both the session and remember-me cookies, mitigating cookie theft via cross-site scripting.

**Remediation.**
- The nginx version number is already hidden, so this part is optional hardening. Removing the `Server` header entirely requires a module such as `headers-more`.
- Set an explicit `SameSite=Lax` (or `Strict`) attribute on session cookies.
- In a production HTTPS deployment, also set the `Secure` cookie attribute and enable HSTS (`Strict-Transport-Security`). These were not applicable to the HTTP test instance.

## Verified controls

Not every tested vector was vulnerable. The following control was tested and found to be effective. It is documented here for completeness and transparency.

**Task duplication into an unauthorized project.**
Kanboard's "duplicate task to another project" feature (`TaskDuplicationController`, `copy` action) was tested for the same class of missing-authorization flaw. Logged in as `alice`, a duplication request was crafted with the destination `project_id` set to Project B, a project `alice` cannot access. The server correctly rejected the request with `HTTP 403 Forbidden` (`{"message":"Access Forbidden"}`), confirming that destination-project authorization is enforced on this endpoint. The documented CVE-2026-25531 describes a related internal method; it could not be reproduced through this feature in v1.2.49.

![Duplication to an unauthorized project rejected with 403 Forbidden](verified-control-403.png)

## Future work

The following areas were identified but not covered in this assessment, and are natural next steps:
- Other documented Kanboard CVEs in this version range, including an authorization edge case in task duplication (CVE-2026-25531) and an authenticated SQL injection in project permissions (CVE-2026-33058).
- HSTS and `Secure`-cookie verification against a production-equivalent HTTPS deployment.
- Broader WSTG coverage: authentication, input validation, and business-logic testing.

## Appendix - test environment

- Target: Kanboard v1.2.49, official Docker image, `http://localhost:8080`.
- Users: `alice` and `bob` (regular users), plus the default administrator.
- Projects: Project A (member: `alice`) and Project B (member: `bob`), with isolated membership.
- Tools: Burp Suite Community Edition, `headercheck`, browser developer tools.
