package io.paymos.papermc.core;

import java.util.regex.Pattern;

/**
 * API key validation, key masking, secret scrubbing, and display/log sanitization helpers.
 *
 * <p>Guarantees that API secrets, webhook secrets, and signed {@code Authorization: HMAC-SHA256}
 * values never appear in PaperMC chat responses, console logs, or error summaries.
 */
public final class PaymosRedactor {

    private static final int MAX_CREDENTIAL_LENGTH = 256;
    private static final Pattern API_KEY_PATTERN =
            Pattern.compile("\\A(?:pk_live_|pk_test_|rk_live_|rk_test_)[A-Za-z0-9_-]+\\z");
    private static final Pattern AUTH_HEADER_REDACT =
            Pattern.compile("(?i)HMAC-SHA256\\s+[A-Za-z0-9_.-]+:[A-Za-z0-9+/=_-]+");
    private static final Pattern WEBHOOK_SIG_REDACT =
            Pattern.compile("(?i)\\bv1\\s*=\\s*[0-9a-f]{16,}");
    private static final Pattern SECRET_TOKEN_REDACT =
            Pattern.compile("(?:(?:sk|rs)_(?:live|test)_|whsec_)[A-Za-z0-9+/=_-]+");
    private static final Pattern API_KEY_REDACT =
            Pattern.compile("(?:pk|rk)_(?:live|test)_[A-Za-z0-9_-]+");
    private static final Pattern WIDGET_KEY_REDACT =
            Pattern.compile("\\bwgt_[A-Za-z0-9_-]+");

    private PaymosRedactor() {
    }

    /** Paymos Merchant API key role determined by prefix. */
    public enum KeyRole {
        /** Payment API key ({@code pk_live_*} or {@code pk_test_*}). */
        PAYMENT("Payment"),
        /** Payout API key ({@code rk_live_*} or {@code rk_test_*}). */
        PAYOUT("Payout");

        private final String displayName;

        KeyRole(String displayName) {
            this.displayName = displayName;
        }

        public String displayName() {
            return displayName;
        }
    }

    /** Paymos environment determined purely by API key prefix on {@code https://api.paymos.io}. */
    public enum KeyEnvironment {
        /** Production mainnet environment ({@code pk_live_*} or {@code rk_live_*}). */
        LIVE("Live"),
        /** Sandbox test environment ({@code pk_test_*} or {@code rk_test_*}). */
        SANDBOX("Sandbox");

        private final String displayName;

        KeyEnvironment(String displayName) {
            this.displayName = displayName;
        }

        public String displayName() {
            return displayName;
        }
    }

    /** Validated metadata parsed from a Paymos Merchant API key. */
    public record KeyMetadata(KeyRole role, KeyEnvironment environment, String maskedKey) {
    }

    /**
     * Validates and classifies a Paymos Merchant API key ({@code pk_live_*}, {@code pk_test_*},
     * {@code rk_live_*}, {@code rk_test_*}). Rejects widget keys ({@code wgt_*}) and control/whitespace chars.
     */
    public static KeyMetadata classifyApiKey(String apiKey) {
        if (apiKey == null || apiKey.isEmpty()) {
            throw new IllegalArgumentException("API key is required.");
        }
        if (apiKey.length() > MAX_CREDENTIAL_LENGTH) {
            throw new IllegalArgumentException("API key exceeds maximum allowed length.");
        }
        if (containsWhitespaceOrControl(apiKey)) {
            throw new IllegalArgumentException("API key must not contain whitespace or control characters.");
        }
        if (apiKey.startsWith("wgt_")) {
            throw new IllegalArgumentException(
                    "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests.");
        }
        if (!API_KEY_PATTERN.matcher(apiKey).matches()) {
            throw new IllegalArgumentException(
                    "API key must start with pk_live_, pk_test_, rk_live_, or rk_test_.");
        }
        if (apiKey.startsWith("pk_live_")) {
            return new KeyMetadata(KeyRole.PAYMENT, KeyEnvironment.LIVE, maskKey(apiKey));
        }
        if (apiKey.startsWith("pk_test_")) {
            return new KeyMetadata(KeyRole.PAYMENT, KeyEnvironment.SANDBOX, maskKey(apiKey));
        }
        if (apiKey.startsWith("rk_live_")) {
            return new KeyMetadata(KeyRole.PAYOUT, KeyEnvironment.LIVE, maskKey(apiKey));
        }
        return new KeyMetadata(KeyRole.PAYOUT, KeyEnvironment.SANDBOX, maskKey(apiKey));
    }

    /**
     * Validates a Paymos Merchant API signing secret without ever echoing its value.
     */
    public static void validateApiSecret(String apiSecret) {
        if (apiSecret == null || apiSecret.isBlank()) {
            throw new IllegalArgumentException("API secret is required.");
        }
        if (apiSecret.length() > MAX_CREDENTIAL_LENGTH) {
            throw new IllegalArgumentException("API secret exceeds maximum allowed length.");
        }
        if (containsControlChar(apiSecret)) {
            throw new IllegalArgumentException("API secret must not contain control characters.");
        }
    }

    /** Returns a masked representation of an API key safe for console logs and admin chat. */
    public static String maskKey(String key) {
        if (key == null || key.isBlank()) {
            return "(not configured)";
        }
        if (key.length() <= 12) {
            int prefixLen = Math.min(4, key.length());
            return key.substring(0, prefixLen) + "****";
        }
        return key.substring(0, 8) + "..." + key.substring(key.length() - 4);
    }

    /**
     * Scrubs active secrets, signed {@code HMAC-SHA256} headers, and known Paymos secret token
     * prefixes from arbitrary text before displaying or logging.
     */
    public static String redact(String text, String... activeSecrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String sanitized = text;
        if (activeSecrets != null) {
            for (String secret : activeSecrets) {
                if (secret != null && !secret.isEmpty()) {
                    sanitized = sanitized.replace(secret, "[REDACTED]");
                    String trimmed = secret.trim();
                    if (!trimmed.isEmpty() && !trimmed.equals(secret)) {
                        sanitized = sanitized.replace(trimmed, "[REDACTED]");
                    }
                }
            }
        }
        sanitized = AUTH_HEADER_REDACT.matcher(sanitized).replaceAll("HMAC-SHA256 [REDACTED]");
        sanitized = WEBHOOK_SIG_REDACT.matcher(sanitized).replaceAll("v1=[REDACTED]");
        sanitized = SECRET_TOKEN_REDACT.matcher(sanitized).replaceAll("[REDACTED]");
        sanitized = API_KEY_REDACT.matcher(sanitized).replaceAll("[REDACTED]");
        sanitized = WIDGET_KEY_REDACT.matcher(sanitized).replaceAll("[REDACTED]");
        return sanitized;
    }

    /**
     * Redacts secrets and removes ASCII control characters, newlines, and legacy Minecraft
     * section-sign formatting codes ({@code §}) so untrusted strings cannot forge log lines or chat formatting.
     */
    public static String sanitizeForDisplay(String text, String... activeSecrets) {
        String redacted = redact(text, activeSecrets);
        if (redacted.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder(redacted.length());
        for (int i = 0; i < redacted.length(); i++) {
            char c = redacted.charAt(i);
            if (c == '\u00A7') {
                // Skip legacy Minecraft formatting prefix and its code char if present
                if (i + 1 < redacted.length()) {
                    i++;
                }
                continue;
            }
            if (c < 0x20 || c == 0x7F) {
                out.append(' ');
            } else {
                out.append(c);
            }
        }
        return out.toString().trim();
    }

    private static boolean containsWhitespaceOrControl(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c <= 0x20 || c == 0x7F || Character.isWhitespace(c)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsControlChar(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c <= 0x1F || c == 0x7F) {
                return true;
            }
        }
        return false;
    }
}
