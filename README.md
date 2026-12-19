# PaymosPayments for PaperMC 1.21+

Official **PaperMC 1.21+** plugin for [Paymos](https://paymos.io) — built for **Java 21** with **zero bundled third-party runtime dependencies**.

Paymos is a **custodial** crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger). It accepts **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimals) and **1 gold-backed asset** (`XAUT`; 6 invoice decimals) across **13 mainnet deposit networks** (**11 withdrawal networks** — `NEAR` and `SUI` are deposit-only), with invoicing in **45 ISO 4217 fiat currencies** or crypto, a **1.0%** standard incoming processing fee (reduced down to **0.3%** on request for high-volume merchants), and **0% Paymos withdrawal commission** (disclosed network fee only).

---

## Features

- **Zero Bundled Third-Party Runtime Dependencies:** Uses only Java 21 standard libraries (`java.net.http.HttpClient`, `javax.crypto.Mac`, `java.security.MessageDigest`, `java.util.Base64`) and the provided PaperMC 1.21+ API (`paper-api` + Kyori Adventure).
- **Strict Main-Thread Safety:** Every Paymos Merchant API call executes asynchronously via `HttpClient#sendAsync` with non-blocking retries off the PaperMC server tick thread. Operator chat responses are rendered with Kyori Adventure `Component`s and dispatched cleanly without blocking ticks.
- **Exact Paymos Wire Contract (`https://api.paymos.io`):**
  - Single shared HTTPS API host for both **Production** (`pk_live_*` / `rk_live_*`) and **Sandbox** (`pk_test_*` / `rk_test_*`) — selected strictly by API key prefix.
  - Canonical HMAC-SHA256 request signing (`Authorization: HMAC-SHA256 {api_key}:{base64}` + `X-Request-Timestamp: {unix}`), RFC 3986 query sorting, `HttpClient.Redirect.NEVER`, and bounded 2 MiB responses.
  - Strict checkout URL allowlisting (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`) before rendering clickable links in chat.
  - Fail-closed offline `X-Webhook-Signature` verifier (`PaymosWebhookVerifier`) with constant-time `MessageDigest.isEqual` over all `(secret, v1)` pairs and zero-downtime `previous-webhook-secret` rotation.
  - Structured RFC 9457 Problem Details handling (`PaymosProblemDetails`) with zero raw exception or secret leaks into chat or server logs.

---

## Installation

1. Requires **PaperMC 1.21+** (or compatible Paper fork) running on **Java 21**.
2. Download `paymos-papermc-1.0.0.jar` from [Hangar](https://hangar.papermc.io) or [GitHub Releases](https://github.com/Paymos-labs/papermc-paymos/releases).
3. Place the JAR into your server's `plugins/` directory and start the server once to generate `plugins/PaymosPayments/config.yml`.
4. Supply credentials via environment variables (strongly recommended over writing secrets to disk):

```bash
export PAYMOS_PROJECT_ID="prj_your_project_id"
export PAYMOS_API_KEY="pk_test_your_payment_key"
export PAYMOS_API_SECRET="your_payment_secret"
# Optional: Payout key for /paymos balances
export PAYMOS_PAYOUT_API_KEY="rk_test_your_payout_key"
export PAYMOS_PAYOUT_API_SECRET="your_payout_secret"
# Optional: Webhook verification secrets (with rotation support)
export PAYMOS_WEBHOOK_SECRET="whsec_primary_secret"
export PAYMOS_PREVIOUS_WEBHOOK_SECRET="whsec_previous_secret"
```

5. Restart the server or run `/paymos reload` (requires `paymos.admin`).

---

## Configuration (`plugins/PaymosPayments/config.yml`)

Non-empty environment variables always override `config.yml`:

| YAML Key | Environment Variable | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `base-url` | `PAYMOS_BASE_URL` | `https://api.paymos.io` | Single HTTPS API origin for Live & Sandbox |
| `timeout-seconds` | `PAYMOS_TIMEOUT_SECONDS` | `15` | End-to-end HTTP request timeout (`1`–`120`s) |
| `project-id` | `PAYMOS_PROJECT_ID` | `""` | Default Paymos Project ID (`prj_...`) for `/paymos invoice` |
| `api-key` | `PAYMOS_API_KEY` | `""` | Payment API key (`pk_live_*` or `pk_test_*`) |
| `api-secret` | `PAYMOS_API_SECRET` | `""` | Payment API signing secret |
| `payout-api-key` | `PAYMOS_PAYOUT_API_KEY` | `""` | Payout API key (`rk_live_*` or `rk_test_*`) for `/paymos balances` |
| `payout-api-secret` | `PAYMOS_PAYOUT_API_SECRET` | `""` | Payout API signing secret |
| `webhook-secret` | `PAYMOS_WEBHOOK_SECRET` | `""` | Primary `X-Webhook-Signature` signing secret |
| `previous-webhook-secret` | `PAYMOS_PREVIOUS_WEBHOOK_SECRET` | `""` | Previous secret accepted during rotation |

---

## Commands & Permissions

All permissions default to `op`.

| Command | Permission | Description |
| :--- | :--- | :--- |
| `/paymos help` | `paymos.use` | Show available commands and usage |
| `/paymos time` | `paymos.use` | Signed `GET /v1/time` check and local clock skew diagnostic |
| `/paymos invoice <amount> <fiat_or_asset> [order_id] [network]` | `paymos.invoice` | Create a hosted checkout invoice via `POST /v1/invoices` and print a clickable validated checkout URL |
| `/paymos status <invoice_id>` | `paymos.use` | Fetch live invoice lifecycle status via `GET /v1/invoices/{id}` |
| `/paymos balances` | `paymos.balance` | Fetch unified merchant asset balances via `GET /v1/balances` (requires Payout `rk_*` key) |
| `/paymos reload` | `paymos.admin` | Reload `config.yml` and environment overrides safely without logging secrets |

---

## Supported Assets, Networks & Currencies

- **4 Stablecoins (2 invoice decimals):** `USDT`, `USDC`, `USD1`, `DAI`
- **1 Gold-Backed Asset (6 invoice decimals):** `XAUT`
- **13 Mainnet Deposit Networks (11 Withdrawal Networks):**
  - Deposits & Withdrawals (11): `TRC20` (Tron), `ERC20` (Ethereum), `BEP20` (BNB Smart Chain), `POLYGON` (Polygon), `ARBITRUM` (Arbitrum), `OPTIMISM` (Optimism), `BASE` (Base), `TON` (TON), `AVAX` (Avalanche), `SOL` (Solana), `PLASMA` (Plasma)
  - Deposit-only (2): `NEAR` (NEAR), `SUI` (Sui)
- **45 ISO 4217 Fiat Currencies:** 39 two-decimal currencies (`USD`, `EUR`, `GBP`, ...), 4 zero-decimal currencies (`JPY`, `KRW`, `VND`, `CLP`), and 2 three-decimal currencies (`BHD`, `KWD`).

---

## Developer API for Other PaperMC Plugins

Other plugins can depend on `PaymosPayments` and reuse its async client and offline webhook verifier:

```java
PaymosPlugin paymos = (PaymosPlugin) Bukkit.getPluginManager().getPlugin("PaymosPayments");

// 1. Create an invoice asynchronously off the server tick thread
paymos.getPaymentClient().ifPresent(client ->
    client.createInvoiceAsync(new PaymosClient.CreateInvoiceRequest(
            "prj_your_project_id", "19.99", "USD", "store-order-1042"))
        .thenAccept(invoice -> {
            // invoice.checkoutUrl() is pre-validated against *.paymos.io HTTPS
        })
);

// 2. Verify incoming Paymos X-Webhook-Signature headers offline (supports secret rotation)
PaymosWebhookVerifier.VerificationResult verification =
    paymos.verifyWebhook(signatureHeader, rawUtf8BodyBytes);
if (verification.valid() && verification.event() != null) {
    String eventType = verification.event().eventType();
}
```

---

## Building & Testing From Source

Requires **JDK 21** and **Apache Maven 3.9+**:

```bash
mvn -B test package
```

The build enforces `-Xlint:all -Werror` (zero compiler warnings), runs all **20/20** Paymos SDK conformance vectors from `contract.json` plus HTTP transport, security, config, and command unit tests, and outputs the slim zero-dependency plugin JAR at `target/paymos-papermc-1.0.0.jar`.

---

## Documentation & Support

- [Paymos Home](https://paymos.io)
- [Merchant API Overview](https://paymos.io/docs/overview)
- [Webhook Verification Guide](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)
- [Terms of Service](https://paymos.io/terms)
- [Privacy Policy](https://paymos.io/privacy)

- Security reports: **security@paymos.io** (see [SECURITY.md](SECURITY.md))
- Support: **support@paymos.io**
- License: [MIT](LICENSE) — Copyright (c) 2026 Paymos Labs
