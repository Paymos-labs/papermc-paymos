# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `papermc-paymos` (`PaymosPayments`), please email **security@paymos.io** with reproduction details. Please do not open a public GitHub issue for undisclosed security vulnerabilities.

## Security Architecture

- **Environment Variable Secret Precedence:** `PaymosPayments` supports supplying `PAYMOS_API_KEY`, `PAYMOS_API_SECRET`, `PAYMOS_PAYOUT_API_KEY`, `PAYMOS_PAYOUT_API_SECRET`, `PAYMOS_WEBHOOK_SECRET`, and `PAYMOS_PREVIOUS_WEBHOOK_SECRET` via process environment variables so secrets do not need to be stored in `plugins/PaymosPayments/config.yml`.
- **HTTPS-Only Transport & No Redirects:** `PaymosClient` enforces `https://` API base URLs (default `https://api.paymos.io`), configures `HttpClient.Redirect.NEVER` so signed `Authorization: HMAC-SHA256` headers are never forwarded across origins, caps response body sizes at 2 MiB, and enforces strict end-to-end request timeouts.
- **Main-Thread Safety:** All HTTP requests execute asynchronously off the PaperMC server tick thread using `java.net.http.HttpClient#sendAsync`, preventing server TPS stalls and watchdog timeouts.
- **Checkout URL Allowlisting:** Every `payment_url` returned by `POST /v1/invoices` or `GET /v1/invoices/{id}` is strictly validated to match `https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}` (single safe non-dot identifier segment, no credentials/`@`, explicit ports, query strings, fragments, control characters, or path traversal) before rendering clickable chat components.
- **Fail-Closed Constant-Time Webhook Verification:** `PaymosWebhookVerifier` verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`) over exact raw UTF-8 payload bytes using constant-time `MessageDigest.isEqual` across all `(secret, v1)` pairs without early exit, enforces fail-closed validation on non-positive timestamps (`t <= 0` or `now <= 0`) and replay skew windows (default 300 seconds), and supports `previous-webhook-secret` rotation.
- **Strict Permission Separation & Zero Secret Leaks:** All `/paymos` permissions (`paymos.use`, `paymos.invoice`, `paymos.balance`, `paymos.admin`) default to `op`. Payment (`pk_*`) and Payout (`rk_*`) key roles are validated before sending requests, public widget keys (`wgt_*`) are rejected, RFC 9457 Problem Details are mapped safely without leaking raw Java exceptions to chat or logs, and `PaymosRedactor` scrubs secrets and signed authorization headers.
- **Zero Bundled Third-Party Runtime Dependencies:** The packaged JAR contains only `io.paymos.papermc.*` classes, `plugin.yml`, `config.yml`, and `META-INF/LICENSE`, relying exclusively on Java 21 standard libraries and the provided PaperMC 1.21+ API.
