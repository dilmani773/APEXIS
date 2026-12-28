# OWASP API Security Top 10 — Knowledge Base
# Used by APEXIS Oracle for RAG-augmented incident report generation

## API1:2023 - Broken Object Level Authorization (BOLA)
Attackers manipulate object IDs in API requests to access unauthorized resources.
Signature: sequential or predictable resource ID probing, accessing other users' data endpoints.
Detection signals: unusual resource ID patterns, cross-user data access, high volume of GET requests to /users/{id} with varying IDs.
Mitigation: implement object-level authorization checks on every endpoint, use random non-sequential IDs.

## API2:2023 - Broken Authentication
Weak or missing authentication mechanisms allow attackers to compromise tokens or credentials.
Signature: high 401 rate, credential stuffing patterns, token reuse from multiple IPs, brute force on /auth/login.
Detection signals: sustained POST /auth/login failures, rotating source IPs, bot user agents, inter-request timing under 2 seconds.
Mitigation: rate limiting on auth endpoints, MFA, token expiry, anomalous login detection.

## API3:2023 - Broken Object Property Level Authorization
Excessive data exposure or mass assignment vulnerabilities in API responses.
Signature: clients receiving more data than needed, attempts to set unauthorized properties via PUT/PATCH.
Detection signals: large response payloads from endpoints that should return minimal data, unexpected property injection in request bodies.
Mitigation: return only required fields, whitelist allowed properties in write operations.

## API4:2023 - Unrestricted Resource Consumption
APIs that do not limit resource usage enable denial of service or excessive billing.
Signature: high request volume from single IP, sustained load on expensive endpoints, 429 cascades followed by IP rotation.
Detection signals: ip_Xs_req_count anomaly, 429 rate spike, inter-request timing under 0.3 seconds, same endpoint repeated.
Mitigation: rate limiting per IP and per user, request throttling, payload size limits.

## API5:2023 - Broken Function Level Authorization
Attackers access admin or privileged functions by manipulating request paths.
Signature: regular users accessing /admin/, /internal/, /config/ endpoints, 403 spikes on admin paths.
Detection signals: is_admin_ep flag, 403 rate elevation, non-admin user IDs on admin endpoints.
Mitigation: role-based access control on all endpoints, deny by default.

## API6:2023 - Unrestricted Access to Sensitive Business Flows
Automated abuse of business logic — scraping, bulk purchasing, account enumeration.
Signature: bot-like regularity, scraping product catalogues, automated checkout flows.
Detection signals: is_bot_ua, suspiciously low latency variance, sequential endpoint access, high requests_in_session.
Mitigation: CAPTCHA, behavioral analysis, device fingerprinting, rate limits on business-critical flows.

## API7:2023 - Server Side Request Forgery (SSRF)
Attackers trick the API server into making requests to internal infrastructure.
Signature: URL parameters containing internal IPs, requests to metadata endpoints, unusual outbound patterns.
Detection signals: endpoint paths containing IP addresses, requests to /metadata, /internal, cloud provider metadata URLs.
Mitigation: validate and sanitize all URL inputs, block requests to internal IP ranges.

## API8:2023 - Security Misconfiguration
Exposed debug endpoints, verbose error messages, missing security headers, open CORS.
Signature: probing for /.env, /config, /debug, /swagger, /graphql, /metrics without authorization.
Detection signals: endpoint_scanning pattern, 404 bursts on sensitive path names, user agents of security scanners.
Mitigation: disable debug endpoints in production, security headers, minimal error messages.

## API9:2023 - Improper Inventory Management
Shadow APIs, deprecated endpoints, undocumented versions still accessible.
Signature: requests to /v1/, /v2/, /api/old/, /legacy/ endpoints, probing multiple API versions.
Detection signals: version string probing in endpoint paths, 404 bursts on versioned paths.
Mitigation: API inventory management, deprecate and remove old endpoints, version lifecycle policies.

## API10:2023 - Unsafe Consumption of APIs
Trusting third-party API responses without validation, leading to injection or data corruption.
Signature: unexpected data shapes from integrated services, injection payloads in API parameters.
Detection signals: unusual payload sizes from third-party integration endpoints, error spikes from external service calls.
Mitigation: validate all third-party API responses, apply same security standards as user input.

---

## Credential Stuffing Attack Pattern
Definition: Using leaked username/password pairs from data breaches to gain unauthorized access.
Behavioral signature: Multiple failed login attempts (401) from rotating IP addresses, bot user agents, tight inter-request timing (0.05-2s), targeting only POST /auth/login.
Statistical indicators: >60% 401 rate on auth endpoint, IP pool of 20-80 addresses per campaign, campaign duration 5-30 minutes.
Risk: Account takeover, lateral movement, data exfiltration from compromised accounts.
Related OWASP: API2 (Broken Authentication), API4 (Unrestricted Resource Consumption).

## Bot Scraping Attack Pattern
Definition: Automated mass extraction of business data (product catalogues, pricing, user data) using bots.
Behavioral signature: Single or few IPs, inhuman request regularity (variance < 50ms), sequential endpoint access, GET-only, no session depth beyond catalogue browsing.
Statistical indicators: is_bot_ua = 1, latency standard deviation < 10ms, requests_in_session > 100, all requests to same endpoint category.
Risk: Intellectual property theft, competitive intelligence, infrastructure load.
Related OWASP: API6 (Unrestricted Access to Sensitive Business Flows).

## Rate Limit Abuse Pattern
Definition: Deliberate circumvention of API rate limits by rotating IPs or spoofing identifiers.
Behavioral signature: 429 cascade followed by IP change, same endpoint targeted repeatedly, very high RPM, small IP rotation pool.
Statistical indicators: ip_60s_429_rate > 0.3, IP rotation every 40-80 requests, req_count anomaly in 60s window.
Risk: Service degradation, resource exhaustion, bypass of security controls.
Related OWASP: API4 (Unrestricted Resource Consumption).

## Token Abuse / Stolen Credential Pattern
Definition: Using a stolen or leaked OAuth bearer token to access sensitive resources from an unrecognized location.
Behavioral signature: Valid user_id accessing sensitive endpoints (/export, /admin, /analytics) from foreign or unrecognized IP, possibly unusual hour.
Statistical indicators: request country differs from the user's usual country (is_foreign_country_for_user = 1, an impossible-travel signal), IP differs from the IP seen in most of the user's past sessions (is_home_ip_deviation = 1), sometimes is_unknown_geo = 1, ep_sensitivity > 0.7.
Risk: Data exfiltration, privilege escalation, account takeover.
Related OWASP: API2 (Broken Authentication), API5 (Broken Function Level Authorization).

## Endpoint Scanning Pattern
Definition: Systematic probing of API paths to discover undocumented endpoints, admin panels, configuration files.
Behavioral signature: High 404 rate, sequential path enumeration, probing for common sensitive paths (/.env, /admin, /config, /backup, /graphql).
Statistical indicators: ip_300s_404_rate > 0.5, endpoint_depth variation, requests to non-existent paths.
Risk: Discovery of attack surface, information disclosure, finding vulnerable endpoints.
Related OWASP: API8 (Security Misconfiguration), API9 (Improper Inventory Management).

## Data Exfiltration Pattern
Definition: Bulk downloading of sensitive data through legitimate-looking API calls, often after initial access.
Behavioral signature: Requests to /export, /all, bulk data endpoints, abnormally large response payloads, slow latency due to large transfers, often uses valid credentials.
Statistical indicators: log_payload > 12 (>160KB), latency_ms > 1000, is_export_ep = 1, ep_sensitivity > 0.8.
Risk: Mass data breach, regulatory violation (GDPR, PCI-DSS), competitive damage.
Related OWASP: API1 (BOLA), API3 (Broken Object Property Level Authorization).