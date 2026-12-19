package io.paymos.papermc.core;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Fail-closed offline verifier and test-header generator for Paymos {@code X-Webhook-Signature} headers.
 *
 * <p>Implements the exact Paymos webhook verification contract:
 * <ul>
 *   <li>Header: {@code X-Webhook-Signature} ({@code t={unix},v1={64-lower-hex}[,v1=...]})</li>
 *   <li>Signed payload: {@code HMAC-SHA256(secret, "{t}.{raw_utf8_body}")}</li>
 *   <li>Fail-closed on {@code nowSeconds <= 0}, {@code t <= 0}, negative tolerance, or oversized payload</li>
 *   <li>Constant-time {@link MessageDigest#isEqual(byte[], byte[])} evaluated across ALL
 *       {@code (secret, v1)} pairs without early exit</li>
 *   <li>Supports dual-secret rotation ({@code primarySecret} + {@code previousSecret}) and dual-{@code v1=} headers</li>
 *   <li>Never echoes secrets in results or exceptions</li>
 * </ul>
 */
public final class PaymosWebhookVerifier {

    /** Maximum accepted {@code v1=} signature entries per header. */
    public static final int MAX_V1_SIGNATURES = 16;

    /** Maximum accepted candidate signing secrets per verification call. */
    public static final int MAX_SECRETS = 16;

    private static final int MAX_HEADER_SEGMENTS = 32;
    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final HexFormat LOWER_HEX = HexFormat.of();

    private PaymosWebhookVerifier() {
    }

    /** Specific reason a webhook verification failed. */
    public enum FailureReason {
        EMPTY_SECRET,
        TOO_MANY_SECRETS,
        INVALID_CLOCK,
        PAYLOAD_TOO_LARGE,
        MALFORMED_HEADER,
        TIMESTAMP_SKEW,
        SIGNATURE_MISMATCH,
        INVALID_ENVELOPE
    }

    /** Parsed canonical Paymos webhook event envelope. */
    public record ParsedEvent(
            String eventId,
            String eventType,
            int version,
            long occurredAt,
            Map<String, Object> data
    ) {
    }

    /** Outcome of verifying a Paymos webhook header and raw UTF-8 body. */
    public record VerificationResult(
            boolean valid,
            FailureReason reason,
            String message,
            Long timestamp,
            Integer matchedSecretIndex,
            Integer matchedSignatureIndex,
            ParsedEvent event
    ) {
        public static VerificationResult ok(
                long timestamp,
                int secretIndex,
                int signatureIndex,
                ParsedEvent event,
                String message
        ) {
            return new VerificationResult(true, null, message, timestamp, secretIndex, signatureIndex, event);
        }

        public static VerificationResult fail(FailureReason reason, String message, Long timestamp) {
            return new VerificationResult(false, reason, message, timestamp, null, null, null);
        }
    }

    private record ParsedHeader(long timestamp, List<byte[]> validDigests) {
    }

    /** Verifies a webhook using one secret, the current UTC clock, and the default 300-second tolerance. */
    public static VerificationResult verify(String secret, String signatureHeader, byte[] rawBody) {
        return verify(
                secret == null ? List.of() : List.of(secret),
                signatureHeader,
                rawBody,
                Instant.now().getEpochSecond(),
                PaymosConstants.DEFAULT_WEBHOOK_TOLERANCE_SECONDS
        );
    }

    /**
     * Verifies a webhook using primary and optional previous rotation secret against the current UTC clock.
     */
    public static VerificationResult verify(
            String primarySecret,
            String previousSecret,
            String signatureHeader,
            byte[] rawBody
    ) {
        return verify(
                primarySecret,
                previousSecret,
                signatureHeader,
                rawBody,
                Instant.now().getEpochSecond(),
                PaymosConstants.DEFAULT_WEBHOOK_TOLERANCE_SECONDS
        );
    }

    /**
     * Verifies a webhook using primary and optional previous rotation secret with explicit clock and tolerance.
     */
    public static VerificationResult verify(
            String primarySecret,
            String previousSecret,
            String signatureHeader,
            byte[] rawBody,
            long nowSeconds,
            long toleranceSeconds
    ) {
        List<String> candidateSecrets = new ArrayList<>(2);
        if (primarySecret != null && !primarySecret.isBlank()) {
            candidateSecrets.add(primarySecret);
        }
        if (previousSecret != null && !previousSecret.isBlank()) {
            candidateSecrets.add(previousSecret);
        }
        return verify(candidateSecrets, signatureHeader, rawBody, nowSeconds, toleranceSeconds);
    }

    /**
     * Verifies a webhook using a single secret with explicit clock and tolerance window.
     */
    public static VerificationResult verify(
            String secret,
            String signatureHeader,
            byte[] rawBody,
            long nowSeconds,
            long toleranceSeconds
    ) {
        return verify(
                secret == null ? List.of() : List.of(secret),
                signatureHeader,
                rawBody,
                nowSeconds,
                toleranceSeconds
        );
    }

    /**
     * Verifies a webhook against one or more candidate secrets in fail-closed constant time across
     * all {@code (secret, v1)} pairs without early exit.
     */
    public static VerificationResult verify(
            List<String> secrets,
            String signatureHeader,
            byte[] rawBody,
            long nowSeconds,
            long toleranceSeconds
    ) {
        List<String> activeSecrets = new ArrayList<>();
        if (secrets != null) {
            for (String s : secrets) {
                if (s != null && !s.isBlank()) {
                    activeSecrets.add(s);
                }
            }
        }
        if (activeSecrets.isEmpty()) {
            return VerificationResult.fail(
                    FailureReason.EMPTY_SECRET,
                    "At least one non-empty webhook signing secret is required.",
                    null
            );
        }
        if (activeSecrets.size() > MAX_SECRETS) {
            return VerificationResult.fail(
                    FailureReason.TOO_MANY_SECRETS,
                    "Too many webhook signing secrets configured (maximum " + MAX_SECRETS + ").",
                    null
            );
        }
        if (nowSeconds <= 0L) {
            return VerificationResult.fail(
                    FailureReason.INVALID_CLOCK,
                    "Current epoch timestamp must be positive.",
                    null
            );
        }

        byte[] payloadBytes = rawBody == null ? new byte[0] : rawBody;
        if (payloadBytes.length > PaymosConstants.MAX_WEBHOOK_PAYLOAD_BYTES) {
            return VerificationResult.fail(
                    FailureReason.PAYLOAD_TOO_LARGE,
                    "Webhook payload exceeds maximum allowed size ("
                            + PaymosConstants.MAX_WEBHOOK_PAYLOAD_BYTES + " bytes).",
                    null
            );
        }

        ParsedHeader parsed = parseHeader(signatureHeader);
        if (parsed == null) {
            return VerificationResult.fail(
                    FailureReason.MALFORMED_HEADER,
                    "Header " + PaymosConstants.WEBHOOK_SIGNATURE_HEADER
                            + " must contain one positive t=<unix> timestamp and at least one v1=<64-lower-hex> signature.",
                    null
            );
        }

        if (toleranceSeconds < 0L || isOutsideTolerance(nowSeconds, parsed.timestamp(), toleranceSeconds)) {
            return VerificationResult.fail(
                    FailureReason.TIMESTAMP_SKEW,
                    "Webhook timestamp " + parsed.timestamp()
                            + " is outside the allowed tolerance window (" + toleranceSeconds + "s).",
                    parsed.timestamp()
            );
        }

        // Evaluate EVERY (secret, v1) pair with constant-time MessageDigest.isEqual without early exit.
        int matchedSecretIndex = -1;
        int matchedSignatureIndex = -1;
        List<byte[]> digests = parsed.validDigests();
        for (int sIdx = 0; sIdx < activeSecrets.size(); sIdx++) {
            byte[] expected = computeHmac(activeSecrets.get(sIdx), parsed.timestamp(), payloadBytes);
            for (int vIdx = 0; vIdx < digests.size(); vIdx++) {
                boolean equal = MessageDigest.isEqual(digests.get(vIdx), expected);
                if (equal && matchedSecretIndex < 0) {
                    matchedSecretIndex = sIdx;
                    matchedSignatureIndex = vIdx;
                }
            }
        }

        if (matchedSecretIndex < 0) {
            return VerificationResult.fail(
                    FailureReason.SIGNATURE_MISMATCH,
                    "None of the v1 signatures in " + PaymosConstants.WEBHOOK_SIGNATURE_HEADER
                            + " matched the exact raw payload.",
                    parsed.timestamp()
            );
        }

        ParsedEvent event = tryParseEnvelope(payloadBytes);
        String msg = "Signature valid (t=" + parsed.timestamp()
                + ", matched secret #" + (matchedSecretIndex + 1)
                + ", v1 #" + (matchedSignatureIndex + 1) + ").";
        return VerificationResult.ok(parsed.timestamp(), matchedSecretIndex, matchedSignatureIndex, event, msg);
    }

    /**
     * Verifies the signature AND requires the raw payload to be a valid canonical Paymos event envelope.
     */
    public static VerificationResult verifyAndParseEnvelope(
            List<String> secrets,
            String signatureHeader,
            byte[] rawBody,
            long nowSeconds,
            long toleranceSeconds
    ) {
        VerificationResult result = verify(secrets, signatureHeader, rawBody, nowSeconds, toleranceSeconds);
        if (!result.valid()) {
            return result;
        }
        if (result.event() == null) {
            return VerificationResult.fail(
                    FailureReason.INVALID_ENVELOPE,
                    "Signature matched, but payload is not a valid Paymos webhook event JSON envelope.",
                    result.timestamp()
            );
        }
        return result;
    }

    /** Generates a valid {@code X-Webhook-Signature} header ({@code t={unix},v1={64-lower-hex}}) for offline tests. */
    public static String generateHeader(String secret, byte[] rawBody, long timestampSeconds) {
        if (secret == null || secret.isBlank()) {
            throw new IllegalArgumentException("Webhook signing secret must be non-empty.");
        }
        if (timestampSeconds <= 0L) {
            throw new IllegalArgumentException("Timestamp must be positive.");
        }
        byte[] payloadBytes = rawBody == null ? new byte[0] : rawBody;
        if (payloadBytes.length > PaymosConstants.MAX_WEBHOOK_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("Webhook payload exceeds maximum allowed size.");
        }
        byte[] digest = computeHmac(secret, timestampSeconds, payloadBytes);
        return "t=" + timestampSeconds + ",v1=" + LOWER_HEX.formatHex(digest);
    }

    /** Generates a dual-{@code v1=} rotation header signed with both primary and previous secrets. */
    public static String generateRotatedHeader(
            String primarySecret,
            String previousSecret,
            byte[] rawBody,
            long timestampSeconds
    ) {
        if (primarySecret == null || primarySecret.isBlank()
                || previousSecret == null || previousSecret.isBlank()) {
            throw new IllegalArgumentException("Both primary and previous webhook secrets must be non-empty.");
        }
        if (timestampSeconds <= 0L) {
            throw new IllegalArgumentException("Timestamp must be positive.");
        }
        byte[] payloadBytes = rawBody == null ? new byte[0] : rawBody;
        if (payloadBytes.length > PaymosConstants.MAX_WEBHOOK_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("Webhook payload exceeds maximum allowed size.");
        }
        String first = LOWER_HEX.formatHex(computeHmac(primarySecret, timestampSeconds, payloadBytes));
        String second = LOWER_HEX.formatHex(computeHmac(previousSecret, timestampSeconds, payloadBytes));
        return "t=" + timestampSeconds + ",v1=" + first + ",v1=" + second;
    }

    private static ParsedEvent tryParseEnvelope(byte[] rawBody) {
        try {
            String text = new String(rawBody, StandardCharsets.UTF_8);
            Map<String, Object> root = PaymosJson.parseObject(text);
            String eventId = PaymosJson.getString(root, "event_id");
            String eventType = PaymosJson.getString(root, "event_type");
            Long version = PaymosJson.getLong(root, "version");
            Long occurredAt = PaymosJson.getLong(root, "occurred_at");
            Map<String, Object> data = PaymosJson.getObject(root, "data");
            if (eventId == null || eventId.isBlank()
                    || eventType == null || eventType.isBlank()
                    || version == null || version < 1L || version > Integer.MAX_VALUE
                    || occurredAt == null || occurredAt <= 0L
                    || data == null) {
                return null;
            }
            return new ParsedEvent(eventId, eventType, version.intValue(), occurredAt, data);
        } catch (PaymosJson.JsonException ex) {
            return null;
        }
    }

    private static boolean isOutsideTolerance(long nowSeconds, long timestampSeconds, long toleranceSeconds) {
        BigInteger diff = BigInteger.valueOf(nowSeconds).subtract(BigInteger.valueOf(timestampSeconds)).abs();
        return diff.compareTo(BigInteger.valueOf(toleranceSeconds)) > 0;
    }

    private static byte[] computeHmac(String secret, long timestampSeconds, byte[] rawBody) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), HMAC_ALGORITHM));
            mac.update((timestampSeconds + ".").getBytes(StandardCharsets.US_ASCII));
            mac.update(rawBody);
            return mac.doFinal();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HMAC-SHA256 is unavailable in the JRE.", ex);
        }
    }

    private static ParsedHeader parseHeader(String header) {
        if (header == null || header.isEmpty() || header.length() > PaymosConstants.MAX_WEBHOOK_HEADER_LENGTH) {
            return null;
        }
        for (int i = 0; i < header.length(); i++) {
            char c = header.charAt(i);
            if (c < 0x20 || c >= 0x7F) {
                return null;
            }
        }

        String[] parts = header.split(",", -1);
        if (parts.length > MAX_HEADER_SEGMENTS) {
            return null;
        }

        Long timestamp = null;
        int timestampCount = 0;
        List<byte[]> validDigests = new ArrayList<>();

        for (String rawPart : parts) {
            String trimmed = trimAsciiSpaces(rawPart);
            if (trimmed.isEmpty()) {
                return null;
            }
            int eq = trimmed.indexOf('=');
            if (eq < 1 || eq == trimmed.length() - 1) {
                return null;
            }
            String key = trimmed.substring(0, eq);
            String value = trimmed.substring(eq + 1);
            if (key.indexOf(' ') >= 0 || value.indexOf(' ') >= 0) {
                return null;
            }

            if ("t".equals(key)) {
                timestampCount++;
                if (timestampCount > 1 || !isCanonicalPositiveAsciiTimestamp(value)) {
                    return null;
                }
                try {
                    long parsedTs = Long.parseLong(value);
                    if (parsedTs <= 0L) {
                        return null;
                    }
                    timestamp = parsedTs;
                } catch (NumberFormatException ex) {
                    return null;
                }
            } else if ("v1".equals(key)) {
                if (validDigests.size() >= MAX_V1_SIGNATURES || !isSixtyFourLowerHex(value)) {
                    return null;
                }
                validDigests.add(LOWER_HEX.parseHex(value));
            } else if (!isFutureVersionKey(key) || !isEvenHex(value)) {
                return null;
            }
        }

        if (timestamp == null || timestamp <= 0L || timestampCount != 1 || validDigests.isEmpty()) {
            return null;
        }
        return new ParsedHeader(timestamp, List.copyOf(validDigests));
    }

    private static String trimAsciiSpaces(String s) {
        int start = 0;
        int end = s.length();
        while (start < end && s.charAt(start) == ' ') {
            start++;
        }
        while (end > start && s.charAt(end - 1) == ' ') {
            end--;
        }
        return s.substring(start, end);
    }

    private static boolean isCanonicalPositiveAsciiTimestamp(String value) {
        if (value == null || value.isEmpty() || value.length() > 19 || value.charAt(0) == '0') {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static boolean isFutureVersionKey(String key) {
        if (key.length() < 2 || key.charAt(0) != 'v' || key.charAt(1) == '0') {
            return false;
        }
        for (int i = 1; i < key.length(); i++) {
            char c = key.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static boolean isEvenHex(String value) {
        if (value.length() < 2 || (value.length() & 1) != 0) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    private static boolean isSixtyFourLowerHex(String value) {
        if (value == null || value.length() != 64) {
            return false;
        }
        for (int i = 0; i < 64; i++) {
            char c = value.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!hex) {
                return false;
            }
        }
        return true;
    }
}
