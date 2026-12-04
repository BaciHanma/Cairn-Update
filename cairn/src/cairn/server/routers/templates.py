"""Bug bounty project templates for Cairn."""

from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter(tags=["templates"])


class ProjectTemplate(BaseModel):
    id: str
    name: str
    description: str
    origin: str
    goal: str
    hints: list[str]
    suggested_skills: list[str]


TEMPLATES: list[ProjectTemplate] = [
    ProjectTemplate(
        id="bb-wildcard-recon",
        name="Wildcard Recon & Attack Surface Mapping",
        description="Enumerate and map the full attack surface of a wildcard domain before deep testing.",
        origin="*.{domain} — wildcard scope bug bounty program",
        goal="Complete attack surface map: all live subdomains, tech stacks, exposed services, and prioritized high-value targets identified",
        hints=[
            "Start with passive subdomain enumeration (crt.sh, SecurityTrails, Amass passive) before active brute-force",
            "Prioritize targets: admin panels, staging/dev environments, API gateways, legacy apps",
            "Check for subdomain takeover on CNAME pointing to deprovisioned services (S3, Heroku, Azure, etc.)",
            "Identify CDN/WAF (Cloudflare, Akamai, AWS WAF) and find origin IPs via historical DNS, certificate transparency",
            "Screenshot all live hosts and cluster by technology stack for efficient testing",
        ],
        suggested_skills=[
            "subdomain-enum-protocol",
            "wildcard-scope-dive",
            "origin-ip-discovery",
            "subdomain-takeover",
            "internal-portal-discovery",
        ],
    ),
    ProjectTemplate(
        id="bb-auth-access-control",
        name="Authentication & Access Control Exploitation",
        description="Focus on authentication bypass, privilege escalation, and broken access control — common sources of high/critical bounties.",
        origin="*.{domain} — testing authentication and authorization mechanisms",
        goal="All authentication and access control vulnerabilities discovered and validated with PoC: auth bypass, privilege escalation, IDOR, broken RBAC",
        hints=[
            "Map all authentication flows: login, registration, password reset, MFA, SSO (OAuth/SAML)",
            "Test IDOR on every endpoint that uses user-controlled IDs — not just GET, also PUT/DELETE/PATCH",
            "Check JWT: algorithm confusion (none/HS256→RS256), key brute-force, claim manipulation",
            "OAuth: test for open redirect in redirect_uri, state parameter CSRF, token leakage via Referer",
            "Test horizontal and vertical privilege escalation by swapping session tokens between user roles",
            "Look for mass assignment / parameter pollution to escalate roles during registration or profile update",
        ],
        suggested_skills=[
            "auth-bypass-testing",
            "access-control-testing",
            "oauth-testing",
            "jwt-testing",
            "account-provisioning",
            "business-logic-testing",
        ],
    ),
    ProjectTemplate(
        id="bb-injection-rce",
        name="Injection & Remote Code Execution",
        description="Hunt for injection vulnerabilities leading to RCE, data exfiltration, or backend compromise — the highest-impact findings.",
        origin="*.{domain} — testing for injection and code execution vulnerabilities",
        goal="All injection vectors discovered and validated: SQLi, command injection, SSTI, SSRF to RCE, deserialization, XXE with proven impact (data extraction or code execution)",
        hints=[
            "Test every user input parameter (GET, POST, headers, cookies) for SQL injection — including blind and time-based",
            "Identify template engines (Jinja2, Freemarker, Thymeleaf, Twig) and test SSTI with {{7*7}} variations",
            "SSRF: test URL parameters, file imports, webhook URLs, PDF generators — escalate to cloud metadata/internal services",
            "Check file upload for unrestricted type, polyglot files, path traversal in filename, web shell upload",
            "Command injection: test parameters used in system calls, especially file operations, PDF generation, image processing",
            "Deserialization: identify Java/PHP/.NET serialized data in cookies, hidden fields, API parameters",
        ],
        suggested_skills=[
            "sql-injection-testing",
            "command-injection-testing",
            "ssti-testing",
            "ssrf-testing",
            "xxe-testing",
            "deserialization-testing",
            "file-upload-testing",
            "lfi-path-traversal",
        ],
    ),
    ProjectTemplate(
        id="bb-client-side",
        name="Client-Side & XSS Exploitation",
        description="Focus on XSS (reflected, stored, DOM), CSRF, postMessage abuse, and client-side prototype pollution for account takeover chains.",
        origin="*.{domain} — testing client-side vulnerabilities for account takeover and data theft",
        goal="All exploitable client-side vulnerabilities found with impact demonstration: XSS→ATO, CSRF→state change, prototype pollution→XSS chain",
        hints=[
            "Map all reflection points and test for reflected XSS with context-aware payloads (HTML, attribute, JS, URL)",
            "DOM XSS: audit JavaScript sources (location.*, document.*, postMessage) flowing to dangerous sinks (innerHTML, eval, document.write)",
            "Stored XSS: test all user-generated content — profiles, comments, filenames, metadata fields, support tickets",
            "CSP bypass: check for unsafe-inline, nonce reuse, JSONP endpoints, Angular/CDN script gadgets",
            "CSRF: test all state-changing actions — especially those protected only by Referer/Origin headers, not tokens",
            "postMessage: find listeners accepting messages without origin validation, then craft cross-origin exploitation",
        ],
        suggested_skills=[
            "xss-testing",
            "csrf-testing",
            "dom-based-vulnerabilities",
            "csp-bypass",
            "postmessage-exploitation",
            "prototype-pollution",
            "clickjacking-testing",
        ],
    ),
    ProjectTemplate(
        id="bb-api-business-logic",
        name="API Security & Business Logic Flaws",
        description="Deep-dive into API endpoints and business logic — race conditions, payment bypass, rate limit abuse, and hidden endpoints.",
        origin="*.{domain} — testing APIs and business logic for high-impact flaws",
        goal="All API security and business logic vulnerabilities discovered: broken object-level auth, mass assignment, race conditions, payment bypass, hidden admin APIs",
        hints=[
            "Enumerate all API endpoints: crawl JS bundles, check API docs (/swagger, /openapi, /graphql), mobile app traffic",
            "Test GraphQL: introspection query, nested query DoS, batch query auth bypass, field-level access control",
            "Race conditions: test concurrent requests on critical operations — coupons, transfers, votes, one-time-use tokens",
            "Business logic: test negative values, integer overflow, currency conversion, coupon stacking, referral abuse",
            "Hidden parameters: fuzz with common names (admin, role, debug, internal, test) on all endpoints",
            "Rate limiting: test bypass via IP rotation, header manipulation (X-Forwarded-For), endpoint variation",
        ],
        suggested_skills=[
            "api-security-testing",
            "api-recon",
            "graphql-testing",
            "race-condition-testing",
            "business-logic-testing",
            "rate-limit-bypass",
            "hidden-param-discovery",
            "mobile-api-testing",
        ],
    ),
    ProjectTemplate(
        id="bb-infra-misconfig",
        name="Infrastructure & Misconfiguration",
        description="Target server misconfigurations, exposed admin panels, cloud misconfigs, and infrastructure-level vulnerabilities.",
        origin="*.{domain} — testing infrastructure and server configurations",
        goal="All infrastructure vulnerabilities discovered: exposed admin panels, cloud bucket misconfigs, CORS misconfig, host header attacks, request smuggling, information disclosure",
        hints=[
            "CORS: test with Origin headers — null, subdomain of target, attacker domain — check if credentials are reflected",
            "Host header: test for password reset poisoning, cache poisoning, SSRF via Host/X-Forwarded-Host",
            "Request smuggling: test CL.TE and TE.CL on HTTP/1.1 endpoints — especially behind CDN/load balancers",
            "Information disclosure: check /robots.txt, /.git, /.env, /debug, /phpinfo, /server-status, error pages with stack traces",
            "Cloud: test S3 buckets (read/write), Firebase databases (unauthenticated access), Azure blobs",
            "Cache poisoning: test unkeyed headers/params that modify response content (X-Forwarded-Host, utm_ params)",
        ],
        suggested_skills=[
            "cors-testing",
            "host-header-attacks",
            "request-smuggling",
            "information-disclosure",
            "cache-poisoning",
            "firebase-misconfig",
            "source-map-exposure",
            "js-bundle-secrets",
            "waf-bypass",
        ],
    ),
    ProjectTemplate(
        id="bb-full-wildcard-hunt",
        name="Full Wildcard Bug Bounty Campaign",
        description="Complete bug bounty methodology for a wildcard domain — from recon through exploitation to reporting, focused on high/critical findings.",
        origin="*.{domain} — comprehensive bug bounty engagement targeting high/critical vulnerabilities",
        goal="All high and critical vulnerabilities on the wildcard scope discovered, validated with PoC, and documented with clear impact. Full attack surface mapped, all major vulnerability classes tested.",
        hints=[
            "Phase 1 — Recon: subdomain enum → live host discovery → tech stack fingerprint → prioritize targets",
            "Phase 2 — Auth: test all auth flows for bypass, JWT/OAuth/SAML flaws, privilege escalation, IDOR",
            "Phase 3 — Injection: SQLi, SSTI, command injection, SSRF, XXE on every input vector",
            "Phase 4 — Client-side: XSS (reflected/stored/DOM), CSRF on critical actions, prototype pollution",
            "Phase 5 — API/Logic: hidden endpoints, GraphQL, race conditions, business logic, mass assignment",
            "Phase 6 — Infra: CORS, request smuggling, host header attacks, cloud misconfig, cache poisoning",
            "Focus on impact: chain low-severity bugs into high-impact scenarios (e.g., self-XSS + CSRF = stored XSS)",
            "Document everything: clear reproduction steps, impact assessment, affected URLs, and screenshots/videos",
        ],
        suggested_skills=[
            "wildcard-scope-dive",
            "subdomain-enum-protocol",
            "auth-bypass-testing",
            "sql-injection-testing",
            "ssrf-testing",
            "xss-testing",
            "api-security-testing",
            "race-condition-testing",
            "cors-testing",
            "request-smuggling",
            "waf-bypass",
            "report-writing-core",
        ],
    ),
]

TEMPLATE_MAP = {t.id: t for t in TEMPLATES}


@router.get("/templates", response_model=list[ProjectTemplate])
def list_templates():
    return TEMPLATES


@router.get("/templates/{template_id}", response_model=ProjectTemplate)
def get_template(template_id: str):
    t = TEMPLATE_MAP.get(template_id)
    if t is None:
        from fastapi import HTTPException
        raise HTTPException(404, "Template not found")
    return t
