package io.paymos.papermc.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Verifies canonical Paymos product registries, strict URL/amount/path validators, fail-closed
 * webhook verification edges, RFC 9457 Problem Details validation, secret redaction, and strict
 * RFC 8259 JSON parsing/serialization.
 */
class PaymosCatalogAndSecurityTest {

    @Test
    void exactNineInvoiceStatusesMatchWireContract() {
        PaymosConstants.InvoiceStatus[] statuses = PaymosConstants.InvoiceStatus.values();
        assertEquals(9, statuses.length);

        List<String> expected = List.of(
                "awaiting_client",
                "awaiting_payment",
                "confirming",
                "underpaid_waiting",
                "paid",
                "paid_over",
                "underpaid",
                "expired",
                "cancelled"
        );
        for (String wire : expected) {
            PaymosConstants.InvoiceStatus parsed = PaymosConstants.InvoiceStatus.fromWireValue(wire);
            assertNotNull(parsed, "Missing invoice status: " + wire);
            assertEquals(wire, parsed.wireValue());
        }

        assertFalse(PaymosConstants.InvoiceStatus.AWAITING_CLIENT.isTerminal());
        assertFalse(PaymosConstants.InvoiceStatus.CONFIRMING.isTerminal());
        assertTrue(PaymosConstants.InvoiceStatus.PAID.isTerminal());
        assertTrue(PaymosConstants.InvoiceStatus.PAID.isPaid());
        assertTrue(PaymosConstants.InvoiceStatus.PAID_OVER.isPaid());
        assertTrue(PaymosConstants.InvoiceStatus.EXPIRED.isTerminal());
        assertFalse(PaymosConstants.InvoiceStatus.EXPIRED.isPaid());
        assertNull(PaymosConstants.InvoiceStatus.fromWireValue("unknown_status"));
    }

    @Test
    void exactAssetsNetworksAndFortyFiveFiatsMatchCanon() {
        // 4 stablecoins strictly separated from gold-backed XAUT
        assertEquals(4, PaymosConstants.STABLECOINS.size());
        assertEquals(1, PaymosConstants.GOLD_BACKED_ASSETS.size());
        assertEquals(5, PaymosConstants.SUPPORTED_ASSETS.size());
        assertTrue(PaymosConstants.isStablecoin("USDT"));
        assertTrue(PaymosConstants.isStablecoin("USDC"));
        assertTrue(PaymosConstants.isStablecoin("USD1"));
        assertTrue(PaymosConstants.isStablecoin("DAI"));
        assertFalse(PaymosConstants.isStablecoin("XAUT"));
        assertTrue(PaymosConstants.isGoldBackedAsset("XAUT"));
        assertEquals(2, PaymosConstants.getCurrencyDecimals("USDT"));
        assertEquals(6, PaymosConstants.getCurrencyDecimals("XAUT"));

        // 13 deposit networks / 11 withdrawal networks (NEAR and SUI deposit-only)
        assertEquals(13, PaymosConstants.DEPOSIT_NETWORKS.size());
        assertEquals(11, PaymosConstants.WITHDRAWAL_NETWORKS.size());
        assertEquals(2, PaymosConstants.DEPOSIT_ONLY_NETWORKS.size());
        assertTrue(PaymosConstants.isDepositNetwork("NEAR"));
        assertTrue(PaymosConstants.isDepositNetwork("SUI"));
        assertFalse(PaymosConstants.isWithdrawalNetwork("NEAR"));
        assertFalse(PaymosConstants.isWithdrawalNetwork("SUI"));
        assertTrue(PaymosConstants.isDepositOnlyNetwork("NEAR"));
        assertTrue(PaymosConstants.isDepositOnlyNetwork("SUI"));
        assertTrue(PaymosConstants.isWithdrawalNetwork("PLASMA"));

        // 45 ISO 4217 fiat currencies & minor units
        assertEquals(45, PaymosConstants.FIAT_CURRENCIES.size());
        assertEquals(0, PaymosConstants.getCurrencyDecimals("JPY"));
        assertEquals(0, PaymosConstants.getCurrencyDecimals("KRW"));
        assertEquals(0, PaymosConstants.getCurrencyDecimals("VND"));
        assertEquals(0, PaymosConstants.getCurrencyDecimals("CLP"));
        assertEquals(3, PaymosConstants.getCurrencyDecimals("BHD"));
        assertEquals(3, PaymosConstants.getCurrencyDecimals("KWD"));
        assertEquals(2, PaymosConstants.getCurrencyDecimals("USD"));
        assertEquals(2, PaymosConstants.getCurrencyDecimals("EUR"));

        // 18 webhook events
        assertEquals(9, PaymosConstants.INVOICE_WEBHOOK_EVENTS.size());
        assertEquals(6, PaymosConstants.WITHDRAWAL_WEBHOOK_EVENTS.size());
        assertEquals(3, PaymosConstants.PAYMENT_CHANNEL_WEBHOOK_EVENTS.size());
        assertEquals(18, PaymosConstants.WEBHOOK_EVENTS.size());
    }

    @Test
    void checkoutAndApiBaseUrlValidatorsEnforceStrictRoutesAndAuthority() {
        // H-2: ONLY https://checkout.paymos.io/invoice/{safeId} and https://pay.paymos.io/i/{safeId}
        assertTrue(PaymosConstants.isAllowedCheckoutUrl("https://checkout.paymos.io/invoice/inv_123"));
        assertTrue(PaymosConstants.isAllowedCheckoutUrl("https://pay.paymos.io/i/inv_123"));

        assertFalse(PaymosConstants.isAllowedCheckoutUrl("http://checkout.paymos.io/invoice/inv_123"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://evil.example/invoice/inv_123"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://checkout.paymos.io.evil.example/invoice/inv_123"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://paymos.io/docs/overview"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://app.paymos.io/invoice/inv_123"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://checkout.paymos.io/other/inv_123"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://pay.paymos.io/invoice/inv_123"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://checkout.paymos.io/invoice/inv_123/extra"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://checkout.paymos.io/invoice/inv_123?next=evil"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://checkout.paymos.io/invoice/inv_123#frag"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://checkout.paymos.io:8443/invoice/inv_123"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://user@checkout.paymos.io/invoice/inv_123"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://@checkout.paymos.io/invoice/inv_123"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://checkout.paymos.io/invoice/."));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://checkout.paymos.io/invoice/.."));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://checkout.paymos.io/invoice/../admin"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://checkout.paymos.io/invoice/%2e%2e"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://checkout.paymos.io/invoice/inv%2F1"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://checkout.paymos.io/"));

        // M-6: strict API base URL authority/port validation
        assertEquals("https://api.paymos.io", PaymosConstants.validateApiBaseUrl("https://api.paymos.io/", false));
        assertEquals("https://api.paymos.io:443", PaymosConstants.validateApiBaseUrl("https://api.paymos.io:443", false));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosConstants.validateApiBaseUrl("http://api.paymos.io", false));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosConstants.validateApiBaseUrl("https://api.paymos.io/v1", false));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosConstants.validateApiBaseUrl("https://api.paymos.io:", false));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosConstants.validateApiBaseUrl("https://@api.paymos.io", false));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosConstants.validateApiBaseUrl("https://user@api.paymos.io", false));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosConstants.validateApiBaseUrl("https://api.paymos.io:443:443", false));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosConstants.validateApiBaseUrl("http://127.0.0.1:8080", false));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosConstants.validateApiBaseUrl("http://[::1]:", true));
        assertEquals("http://127.0.0.1:8080",
                PaymosConstants.validateApiBaseUrl("http://127.0.0.1:8080", true));
        assertEquals("http://[::1]:8080",
                PaymosConstants.validateApiBaseUrl("http://[::1]:8080", true));
    }

    @Test
    void identifierPathSegmentAndSignerRejectTraversalAndControlChars() {
        // H-1: dot segments and control characters rejected
        assertThrows(IllegalArgumentException.class, () -> PaymosConstants.validateSafeIdentifier(".", "Invoice ID"));
        assertThrows(IllegalArgumentException.class, () -> PaymosConstants.validateSafeIdentifier("..", "Invoice ID"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.encodePathSegment("."));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.encodePathSegment(".."));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.encodePathSegment("inv\n1"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.encodePathSegment("inv\r1"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.encodePathSegment("inv\u00001"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.encodePathSegment("inv\u007F1"));
        assertEquals("inv_123", PaymosSigner.encodePathSegment("inv_123"));

        // M-5: stringToSign path traversal, query prefix, fragment, and buildQuery null/blank/control guards
        for (String badPath : List.of(
                "/v1/./invoices",
                "/v1/../invoices",
                "/v1/invoices/.",
                "/v1/invoices/..",
                "/v1/invoices?limit=1",
                "/v1/invoices#frag",
                "/v1/%2e%2e/invoices",
                "/v1/%2E/invoices",
                "/v1/%2f/invoices",
                "/v1/%252e/invoices",
                "/v1\\invoices"
        )) {
            assertThrows(IllegalArgumentException.class,
                    () -> PaymosSigner.stringToSign("1700000000", "GET", badPath, "", ""),
                    "Expected path to be rejected: " + badPath);
        }

        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.stringToSign("1700000000", "GET", "/v1/invoices", "limit=50", ""));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosSigner.stringToSign("1700000000", "GET", "/v1/invoices", "?limit=50#frag", ""));

        Map<String, Object> nullKeyMap = new HashMap<>();
        nullKeyMap.put(null, "1");
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.buildQuery(nullKeyMap));

        Map<String, Object> blankKeyMap = Map.of("  ", "1");
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.buildQuery(blankKeyMap));

        Map<String, Object> ctrlKeyMap = Map.of("key\n", "1");
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.buildQuery(ctrlKeyMap));

        Map<String, Object> ctrlValMap = Map.of("key", "val\r\n");
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.buildQuery(ctrlValMap));

        Map<String, Object> ctrlListValMap = Map.of("status", List.of("paid", "bad\u0000"));
        assertThrows(IllegalArgumentException.class, () -> PaymosSigner.buildQuery(ctrlListValMap));
    }

    @Test
    void amountValidationRespectsCurrencyMinorUnits() {
        assertEquals("10.00", PaymosConstants.validateInvoiceAmount("10.00", "USD"));
        assertEquals("5000", PaymosConstants.validateInvoiceAmount("5000", "JPY"));
        assertEquals("1.234", PaymosConstants.validateInvoiceAmount("1.234", "KWD"));
        assertEquals("0.001250", PaymosConstants.validateInvoiceAmount("0.001250", "XAUT"));

        assertThrows(IllegalArgumentException.class, () -> PaymosConstants.validateInvoiceAmount("0", "USD"));
        assertThrows(IllegalArgumentException.class, () -> PaymosConstants.validateInvoiceAmount("-5.00", "USD"));
        assertThrows(IllegalArgumentException.class, () -> PaymosConstants.validateInvoiceAmount("10.123", "USD"));
        assertThrows(IllegalArgumentException.class, () -> PaymosConstants.validateInvoiceAmount("100.5", "JPY"));
        assertThrows(IllegalArgumentException.class, () -> PaymosConstants.validateInvoiceAmount("0.1234567", "XAUT"));
        assertThrows(IllegalArgumentException.class, () -> PaymosConstants.validateInvoiceAmount("10.00", "BTC"));
    }

    @Test
    void problemDetailsEnforcesCodeRegexStatusBoundsTypeAllowlistAndErrorCap() {
        // H-4: compact constructors & localError reject out-of-range status and invalid code
        assertThrows(IllegalArgumentException.class,
                () -> new PaymosProblemDetails("about:blank", "Err", 0, "d", "ok", null, List.of()));
        assertThrows(IllegalArgumentException.class,
                () -> new PaymosProblemDetails("about:blank", "Err", 600, "d", "ok", null, List.of()));
        assertThrows(IllegalArgumentException.class,
                () -> new PaymosProblemDetails("about:blank", "Err", 400, "d", "BAD CODE!", null, List.of()));
        assertThrows(IllegalArgumentException.class,
                () -> new PaymosProblemDetails.FieldError("../evil", "f", "m"));
        assertThrows(IllegalArgumentException.class,
                () -> PaymosProblemDetails.localError(0, "network_error", "Err", "detail"));

        assertEquals(PaymosProblemDetails.ERROR_CODES_DOCS_URL, PaymosProblemDetails.typeUri("BAD CODE!"));
        assertEquals(PaymosProblemDetails.ERROR_CODES_DOCS_URL + "#validation",
                PaymosProblemDetails.typeUri("validation"));

        PaymosProblemDetails localFallback = PaymosProblemDetails.localError(400, "BAD CODE!", "Bad", "detail");
        assertEquals("validation", localFallback.code());
        assertEquals(PaymosProblemDetails.ERROR_CODES_DOCS_URL + "#validation", localFallback.type());

        // H-4 + M-7: parse rejects status=200 on error response, Long overflow, bad code, untrusted type URI
        Map<String, Object> spoofed = new LinkedHashMap<>();
        spoofed.put("type", "https://evil.example/phish");
        spoofed.put("title", "Spoofed");
        spoofed.put("status", 200L);
        spoofed.put("code", "BAD CODE#evil");
        spoofed.put("detail", "Malformed");
        PaymosProblemDetails parsedSpoofed = PaymosProblemDetails.parse(400, spoofed);
        assertEquals(400, parsedSpoofed.status());
        assertEquals("validation", parsedSpoofed.code());
        assertEquals("https://paymos.io/docs/errors/codes#validation", parsedSpoofed.type());

        Map<String, Object> overflowStatus = Map.of(
                "type", "https://paymos.io/docs/errors/codes#conflict",
                "status", 999_999_999_999L,
                "code", "conflict",
                "detail", "Conflict"
        );
        PaymosProblemDetails parsedOverflow = PaymosProblemDetails.parse(409, overflowStatus);
        assertEquals(409, parsedOverflow.status());
        assertEquals("https://paymos.io/docs/errors/codes#conflict", parsedOverflow.type());

        // L-4: cap errors array at MAX_FIELD_ERRORS (50) and sanitize invalid FieldError codes
        List<Map<String, Object>> manyErrors = new ArrayList<>();
        for (int i = 0; i < 75; i++) {
            manyErrors.add(Map.of(
                    "code", i == 0 ? "INVALID CODE!" : "field_required",
                    "field", "f" + i,
                    "message", "Required."
            ));
        }
        Map<String, Object> cappedPayload = Map.of(
                "type", "javascript:alert(1)",
                "status", 400L,
                "code", "validation_failed",
                "detail", "Many errors",
                "errors", manyErrors
        );
        PaymosProblemDetails capped = PaymosProblemDetails.parse(400, cappedPayload);
        assertEquals(PaymosProblemDetails.MAX_FIELD_ERRORS, capped.errors().size());
        assertEquals("validation", capped.errors().get(0).code());
        assertEquals("https://paymos.io/docs/errors/codes#validation_failed", capped.type());
    }

    @Test
    void webhookVerifierFailsClosedOnInvalidClockTimestampMalformedAndRotation() {
        byte[] body = "{\"event_id\":\"evt_rot\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_1\"}}"
                .getBytes(StandardCharsets.UTF_8);
        String primary = "whsec_primary_01";
        String previous = "whsec_previous_02";
        long now = 1700000000L;

        // Valid primary & previous rotation
        String prevHeader = PaymosWebhookVerifier.generateHeader(previous, body, now);
        PaymosWebhookVerifier.VerificationResult rotatedOk =
                PaymosWebhookVerifier.verify(primary, previous, prevHeader, body, now, 300L);
        assertTrue(rotatedOk.valid());
        assertEquals(1, rotatedOk.matchedSecretIndex());
        assertEquals(0, rotatedOk.matchedSignatureIndex());

        String dualHeader = PaymosWebhookVerifier.generateRotatedHeader(primary, previous, body, now);
        PaymosWebhookVerifier.VerificationResult dualWithPrevOnly =
                PaymosWebhookVerifier.verify(previous, null, dualHeader, body, now, 300L);
        assertTrue(dualWithPrevOnly.valid());
        assertEquals(0, dualWithPrevOnly.matchedSecretIndex());
        assertEquals(1, dualWithPrevOnly.matchedSignatureIndex());

        // Fail-closed: now_epoch <= 0
        PaymosWebhookVerifier.VerificationResult zeroNow =
                PaymosWebhookVerifier.verify(primary, prevHeader, body, 0L, 300L);
        assertFalse(zeroNow.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.INVALID_CLOCK, zeroNow.reason());

        PaymosWebhookVerifier.VerificationResult negNow =
                PaymosWebhookVerifier.verify(primary, prevHeader, body, -50L, 300L);
        assertFalse(negNow.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.INVALID_CLOCK, negNow.reason());

        // Fail-closed: t <= 0 and leading zero t=01700000000 (L-5)
        String zeroTsHeader = "t=0,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER,
                PaymosWebhookVerifier.verify(primary, zeroTsHeader, body, now, 300L).reason());

        String negTsHeader = "t=-1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER,
                PaymosWebhookVerifier.verify(primary, negTsHeader, body, now, 300L).reason());

        String leadingZeroTs = "t=0" + prevHeader.substring(2);
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER,
                PaymosWebhookVerifier.verify(previous, leadingZeroTs, body, now, 300L).reason());

        // L-5: Truly uppercase hex digest with lowercase t= and v1= keys must be rejected
        int v1Idx = prevHeader.indexOf(",v1=");
        String upperDigestHeader = prevHeader.substring(0, v1Idx + 4)
                + prevHeader.substring(v1Idx + 4).toUpperCase(Locale.ROOT);
        assertTrue(upperDigestHeader.startsWith("t=1700000000,v1="));
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER,
                PaymosWebhookVerifier.verify(previous, upperDigestHeader, body, now, 300L).reason());

        // L-5: CRLF in header rejected
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER,
                PaymosWebhookVerifier.verify(previous, prevHeader + "\r\nX-Injected: 1", body, now, 300L).reason());

        // L-5: >16 v1= signatures rejected
        StringBuilder tooManyV1 = new StringBuilder("t=").append(now);
        String validHex = prevHeader.substring(v1Idx + 4);
        for (int i = 0; i < PaymosWebhookVerifier.MAX_V1_SIGNATURES + 1; i++) {
            tooManyV1.append(",v1=").append(validHex);
        }
        assertEquals(PaymosWebhookVerifier.FailureReason.MALFORMED_HEADER,
                PaymosWebhookVerifier.verify(previous, tooManyV1.toString(), body, now, 300L).reason());

        // Replay skew rejected
        PaymosWebhookVerifier.VerificationResult skewed =
                PaymosWebhookVerifier.verify(previous, prevHeader, body, now + 301L, 300L);
        assertFalse(skewed.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.TIMESTAMP_SKEW, skewed.reason());

        // Negative tolerance rejected
        assertEquals(PaymosWebhookVerifier.FailureReason.TIMESTAMP_SKEW,
                PaymosWebhookVerifier.verify(previous, prevHeader, body, now, -1L).reason());

        // Future v2 field ignored cleanly when v1 matches
        String futureVersionHeader = prevHeader + ",v2=deadbeef";
        assertTrue(PaymosWebhookVerifier.verify(previous, futureVersionHeader, body, now, 300L).valid());

        // Wrong secret rejected without echoing secret
        PaymosWebhookVerifier.VerificationResult wrongSecret =
                PaymosWebhookVerifier.verify("whsec_wrong_99", prevHeader, body, now, 300L);
        assertFalse(wrongSecret.valid());
        assertEquals(PaymosWebhookVerifier.FailureReason.SIGNATURE_MISMATCH, wrongSecret.reason());
        assertFalse(wrongSecret.message().contains("whsec_wrong_99"));

        // Oversized payload rejected
        byte[] oversized = new byte[PaymosConstants.MAX_WEBHOOK_PAYLOAD_BYTES + 1];
        assertEquals(PaymosWebhookVerifier.FailureReason.PAYLOAD_TOO_LARGE,
                PaymosWebhookVerifier.verify(primary, prevHeader, oversized, now, 300L).reason());
    }

    @Test
    void redactorPreservesProseAndJsonWhileScrubbingKeysSecretsAndV1Signatures() {
        PaymosRedactor.KeyMetadata livePay = PaymosRedactor.classifyApiKey("pk_live_abc123456789");
        assertEquals(PaymosRedactor.KeyRole.PAYMENT, livePay.role());
        assertEquals(PaymosRedactor.KeyEnvironment.LIVE, livePay.environment());

        PaymosRedactor.KeyMetadata testPayout = PaymosRedactor.classifyApiKey("rk_test_xyz987654321");
        assertEquals(PaymosRedactor.KeyRole.PAYOUT, testPayout.role());
        assertEquals(PaymosRedactor.KeyEnvironment.SANDBOX, testPayout.environment());

        assertThrows(IllegalArgumentException.class, () -> PaymosRedactor.classifyApiKey("wgt_public_key"));
        assertThrows(IllegalArgumentException.class, () -> PaymosRedactor.classifyApiKey("pk_test_bad key"));
        assertThrows(IllegalArgumentException.class, () -> PaymosRedactor.validateApiSecret("  "));

        // H-5: plain prose must NOT be corrupted
        assertEquals("Invalid HMAC-SHA256 signature.",
                PaymosRedactor.redact("Invalid HMAC-SHA256 signature."));
        assertEquals("Use pk_live_*, rk_test_*, or wgt_* keys (not bare wgt_).",
                PaymosRedactor.redact("Use pk_live_*, rk_test_*, or wgt_* keys (not bare wgt_)."));

        // H-5: JSON escaping \" must NOT be swallowed by AUTH_HEADER_REDACT
        String jsonWithAuth = "{\"detail\":\"Bad header HMAC-SHA256 pk_test_key:SIG==\"}";
        String redactedJson = PaymosRedactor.redact(jsonWithAuth);
        assertEquals("{\"detail\":\"Bad header HMAC-SHA256 [REDACTED]\"}", redactedJson);
        assertEquals("Bad header HMAC-SHA256 [REDACTED]",
                PaymosJson.getString(PaymosJson.parseObject(redactedJson), "detail"));

        // H-5: short tokens, base64 padding, trailing sentence periods preserved, v1= (and spaced v1 = ), pk_/rk_/wgt_
        String shortSk = "sk_" + "live_" + "a1==";
        String shortWh = "whsec_ab";
        assertEquals("Failed with [REDACTED] and [REDACTED].",
                PaymosRedactor.redact("Failed with " + shortSk + " and " + shortWh + "."));

        String sigAndKeys = "t=1700000000,v1=0123456789abcdef0123456789abcdef "
                + "v1 = 0123456789ABCDEF0123456789abcdef "
                + "pk_live_abc123 rk_test_xyz987 wgt_pub123";
        String scrubbed = PaymosRedactor.redact(sigAndKeys);
        assertFalse(scrubbed.contains("0123456789abcdef"));
        assertFalse(scrubbed.contains("0123456789ABCDEF"));
        assertFalse(scrubbed.contains("pk_live_abc123"));
        assertFalse(scrubbed.contains("rk_test_xyz987"));
        assertFalse(scrubbed.contains("wgt_pub123"));
        assertTrue(scrubbed.contains("v1=[REDACTED]"));

        // Chat/log display sanitization strips Minecraft § codes and control chars
        String sanitized = PaymosRedactor.sanitizeForDisplay(
                "Error \u00A7cFakeRed\nInjected " + shortSk, shortSk);
        assertFalse(sanitized.contains(shortSk));
        assertFalse(sanitized.contains("\u00A7"));
        assertFalse(sanitized.contains("\n"));
        assertTrue(sanitized.contains("FakeRed"));
    }

    @Test
    void jsonParserAndSerializerEnforceStrictRfc8259AndSymmetricMaxDepth() {
        Map<String, Object> parsed = PaymosJson.parseObject("{\"a\":1,\"b\":\"ok\",\"c\":true,\"d\":null}");
        assertEquals(1L, parsed.get("a"));
        assertEquals("ok", parsed.get("b"));
        assertEquals(Boolean.TRUE, parsed.get("c"));
        assertNull(parsed.get("d"));

        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parse("{\"a\":1,\"a\":2}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parse("{\"a\":01}"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parse("{\"a\":1} trailing"));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parse("{\"a\":\"line\nbreak\"}"));

        // L-2 / L-5: symmetric MAX_DEPTH (64 allowed, 65 rejected for BOTH parse and stringify)
        String depth64Json = "[".repeat(PaymosJson.MAX_DEPTH) + "1" + "]".repeat(PaymosJson.MAX_DEPTH);
        String depth65Json = "[".repeat(PaymosJson.MAX_DEPTH + 1) + "1" + "]".repeat(PaymosJson.MAX_DEPTH + 1);
        Object parsed64 = PaymosJson.parse(depth64Json);
        assertEquals(depth64Json, PaymosJson.stringify(parsed64));
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.parse(depth65Json));

        List<Object> nested65 = List.of(parsed64);
        assertThrows(PaymosJson.JsonException.class, () -> PaymosJson.stringify(nested65));
    }
}
