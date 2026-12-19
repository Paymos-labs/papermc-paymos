package io.paymos.papermc.core;

import java.math.BigDecimal;
import java.net.URI;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Canonical Paymos Merchant API v1 constants, invoice status lifecycle, asset/network/fiat
 * catalogs, webhook event types, and strict URL/amount validators.
 *
 * <p>Paymos is a custodial crypto payment processor with unified double-entry merchant balances
 * per asset. It accepts 4 stablecoins ({@code USDT}, {@code USDC}, {@code USD1}, {@code DAI})
 * and 1 gold-backed asset ({@code XAUT}) across 13 mainnet deposit networks (11 withdrawal
 * networks; {@code NEAR} and {@code SUI} are deposit-only), invoicing in 45 ISO 4217 fiat
 * currencies or crypto, 1.0% standard incoming processing fee (down to 0.3% on request for
 * high-volume merchants), and 0% Paymos withdrawal commission (disclosed network fee only).
 */
public final class PaymosConstants {

    /** Single shared Merchant API origin for both Production and Sandbox (selected by API key prefix). */
    public static final String API_BASE_URL = "https://api.paymos.io";

    /** Canonical Merchant API hostname. */
    public static final String API_HOST = "api.paymos.io";

    /** Paymos Merchant Dashboard URL. */
    public static final String DASHBOARD_URL = "https://app.paymos.io";

    /** Canonical hosted checkout URL prefix ({@code https://checkout.paymos.io/invoice/{invoice_id}}). */
    public static final String CHECKOUT_BASE_URL = "https://checkout.paymos.io/invoice/";

    /** Canonical short checkout URL prefix ({@code https://pay.paymos.io/i/{invoice_id}}). */
    public static final String SHORT_CHECKOUT_BASE_URL = "https://pay.paymos.io/i/";

    /** Canonical HTTP Authorization header name. */
    public static final String AUTHORIZATION_HEADER = "Authorization";

    /** Canonical Authorization scheme prefix ({@code HMAC-SHA256 {api_key}:{base64}}). */
    public static final String AUTHORIZATION_SCHEME_PREFIX = "HMAC-SHA256 ";

    /** Canonical request Unix timestamp HTTP header name. */
    public static final String REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp";

    /** Canonical webhook signature HTTP header name. */
    public static final String WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature";

    /** Default webhook replay protection tolerance window in seconds (5 minutes). */
    public static final long DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300L;

    /** Maximum accepted raw webhook payload size in bytes (1 MiB). */
    public static final int MAX_WEBHOOK_PAYLOAD_BYTES = 1024 * 1024;

    /** Maximum accepted {@code X-Webhook-Signature} header length in characters. */
    public static final int MAX_WEBHOOK_HEADER_LENGTH = 4096;

    /** Plugin version matching {@code pom.xml} and {@code plugin.yml}. */
    public static final String PLUGIN_VERSION = "1.0.0";

    /** Canonical User-Agent string sent with Merchant API requests. */
    public static final String USER_AGENT = "paymos-papermc/" + PLUGIN_VERSION;

    /** Standard incoming processing fee percentage. */
    public static final String STANDARD_INCOMING_FEE_PERCENT = "1.0";

    /** High-volume incoming processing fee percentage available on request. */
    public static final String HIGH_VOLUME_INCOMING_FEE_PERCENT = "0.3";

    /** Paymos withdrawal commission percentage (disclosed network fee only). */
    public static final String PAYMOS_WITHDRAWAL_COMMISSION_PERCENT = "0";

    /** Default HTTP request timeout in seconds. */
    public static final int DEFAULT_TIMEOUT_SECONDS = 15;

    /** Minimum allowed HTTP timeout in seconds. */
    public static final int MIN_TIMEOUT_SECONDS = 1;

    /** Maximum allowed HTTP timeout in seconds. */
    public static final int MAX_TIMEOUT_SECONDS = 120;

    /** Maximum accepted {@code external_order_id} length per Merchant API contract. */
    public static final int MAX_EXTERNAL_ORDER_ID_LENGTH = 128;

    private static final int MAX_URL_LENGTH = 2048;
    private static final Pattern STRICT_DECIMAL_PATTERN = Pattern.compile("\\A\\d{1,20}(?:\\.\\d{1,18})?\\z");
    private static final Pattern SAFE_IDENTIFIER_PATTERN = Pattern.compile("\\A[A-Za-z0-9_\\-.:]{1,128}\\z");
    private static final Pattern CHECKOUT_ID_PATTERN =
            Pattern.compile("\\A[A-Za-z0-9_-](?:[A-Za-z0-9_.-]{0,126}[A-Za-z0-9_-])?\\z");

    /**
     * Exact 9 canonical Paymos invoice lifecycle statuses.
     */
    public enum InvoiceStatus {
        AWAITING_CLIENT("awaiting_client", false, false),
        AWAITING_PAYMENT("awaiting_payment", false, false),
        CONFIRMING("confirming", false, false),
        UNDERPAID_WAITING("underpaid_waiting", false, false),
        PAID("paid", true, true),
        PAID_OVER("paid_over", true, true),
        UNDERPAID("underpaid", true, false),
        EXPIRED("expired", true, false),
        CANCELLED("cancelled", true, false);

        private final String wireValue;
        private final boolean terminal;
        private final boolean paid;

        InvoiceStatus(String wireValue, boolean terminal, boolean paid) {
            this.wireValue = wireValue;
            this.terminal = terminal;
            this.paid = paid;
        }

        /** Returns the canonical snake_case Merchant API status wire string. */
        public String wireValue() {
            return wireValue;
        }

        /** Returns {@code true} if this status is terminal ({@code is_final == true}). */
        public boolean isTerminal() {
            return terminal;
        }

        /** Returns {@code true} if the invoice is fully settled ({@code paid} or {@code paid_over}). */
        public boolean isPaid() {
            return paid;
        }

        /**
         * Resolves a canonical wire status string to an {@link InvoiceStatus}, or {@code null} if unknown.
         */
        public static InvoiceStatus fromWireValue(String value) {
            if (value == null || value.isBlank()) {
                return null;
            }
            String normalized = value.trim().toLowerCase(Locale.ROOT);
            for (InvoiceStatus status : values()) {
                if (status.wireValue.equals(normalized)) {
                    return status;
                }
            }
            return null;
        }
    }

    /** Supported Paymos crypto asset metadata. */
    public record SupportedAsset(String symbol, String category, int invoiceDecimals, String description) {
        public SupportedAsset {
            Objects.requireNonNull(symbol, "symbol");
            Objects.requireNonNull(category, "category");
            Objects.requireNonNull(description, "description");
        }
    }

    /** Supported Paymos mainnet network metadata. */
    public record SupportedNetwork(String code, String displayName, boolean depositsEnabled, boolean withdrawalsEnabled) {
        public SupportedNetwork {
            Objects.requireNonNull(code, "code");
            Objects.requireNonNull(displayName, "displayName");
        }
    }

    /** The 4 supported stablecoins (2 invoice decimal places). */
    public static final List<String> STABLECOINS = List.of("USDT", "USDC", "USD1", "DAI");

    /** The 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins). */
    public static final List<String> GOLD_BACKED_ASSETS = List.of("XAUT");

    /**
     * All 5 supported settlement assets: 4 stablecoins ({@code USDT}, {@code USDC}, {@code USD1}, {@code DAI})
     * and 1 gold-backed asset ({@code XAUT}).
     */
    public static final List<SupportedAsset> SUPPORTED_ASSETS = List.of(
            new SupportedAsset("USDT", "Stablecoin", 2, "Tether USD stablecoin"),
            new SupportedAsset("USDC", "Stablecoin", 2, "USD Coin stablecoin"),
            new SupportedAsset("USD1", "Stablecoin", 2, "USD1 stablecoin"),
            new SupportedAsset("DAI", "Stablecoin", 2, "DAI stablecoin"),
            new SupportedAsset("XAUT", "Gold-backed asset", 6, "Tether Gold (gold-backed asset)")
    );

    /** Invoice decimal precision for each of the 5 supported crypto assets. */
    public static final Map<String, Integer> CRYPTO_ASSET_DECIMALS = Map.of(
            "USDT", 2,
            "USDC", 2,
            "USD1", 2,
            "DAI", 2,
            "XAUT", 6
    );

    /**
     * All 13 supported mainnet deposit networks (11 withdrawal networks; {@code NEAR} and {@code SUI} are deposit-only).
     */
    public static final List<SupportedNetwork> SUPPORTED_NETWORKS = List.of(
            new SupportedNetwork("TRC20", "Tron", true, true),
            new SupportedNetwork("ERC20", "Ethereum", true, true),
            new SupportedNetwork("BEP20", "BNB Smart Chain", true, true),
            new SupportedNetwork("POLYGON", "Polygon", true, true),
            new SupportedNetwork("ARBITRUM", "Arbitrum", true, true),
            new SupportedNetwork("OPTIMISM", "Optimism", true, true),
            new SupportedNetwork("BASE", "Base", true, true),
            new SupportedNetwork("TON", "TON", true, true),
            new SupportedNetwork("AVAX", "Avalanche", true, true),
            new SupportedNetwork("SOL", "Solana", true, true),
            new SupportedNetwork("NEAR", "NEAR", true, false),
            new SupportedNetwork("SUI", "Sui", true, false),
            new SupportedNetwork("PLASMA", "Plasma", true, true)
    );

    /** Canonical wire codes of all 13 mainnet deposit networks. */
    public static final List<String> DEPOSIT_NETWORKS = List.of(
            "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
            "BASE", "TON", "AVAX", "SOL", "NEAR", "SUI", "PLASMA"
    );

    /** Canonical wire codes of all 11 mainnet withdrawal networks. */
    public static final List<String> WITHDRAWAL_NETWORKS = List.of(
            "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
            "BASE", "TON", "AVAX", "SOL", "PLASMA"
    );

    /** Deposit-only networks that do not support withdrawals ({@code NEAR} and {@code SUI}). */
    public static final List<String> DEPOSIT_ONLY_NETWORKS = List.of("NEAR", "SUI");

    /**
     * All 45 supported ISO 4217 fiat invoicing currencies mapped to minor-unit decimal precision.
     *
     * <ul>
     *   <li>0 decimals (4): {@code JPY}, {@code KRW}, {@code VND}, {@code CLP}</li>
     *   <li>3 decimals (2): {@code BHD}, {@code KWD}</li>
     *   <li>2 decimals (39): remaining supported fiat currencies</li>
     * </ul>
     */
    public static final Map<String, Integer> FIAT_CURRENCIES;

    static {
        Map<String, Integer> fiats = new LinkedHashMap<>();
        String[] twoDecimal = {
                "USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD",
                "PLN", "CZK", "DKK", "SEK", "NOK", "HUF",
                "RUB", "UAH", "GEL",
                "CNY", "HKD", "INR", "IDR", "MYR", "PHP", "THB", "PKR", "SGD",
                "BRL", "MXN", "ARS",
                "TRY", "AED", "ILS", "NGN", "ZAR",
                "BDT", "BMD", "LKR", "MMK", "SAR", "TWD"
        };
        for (String code : twoDecimal) {
            fiats.put(code, 2);
        }
        for (String code : new String[]{"JPY", "KRW", "VND", "CLP"}) {
            fiats.put(code, 0);
        }
        for (String code : new String[]{"BHD", "KWD"}) {
            fiats.put(code, 3);
        }
        FIAT_CURRENCIES = Collections.unmodifiableMap(fiats);
    }

    /** Canonical invoice webhook event types (9). */
    public static final List<String> INVOICE_WEBHOOK_EVENTS = List.of(
            "invoice.awaiting_payment",
            "invoice.confirming",
            "invoice.underpaid_waiting",
            "invoice.paid",
            "invoice.paid_over",
            "invoice.underpaid",
            "invoice.expired",
            "invoice.cancelled",
            "invoice.paid_late"
    );

    /** Canonical withdrawal webhook event types (6). */
    public static final List<String> WITHDRAWAL_WEBHOOK_EVENTS = List.of(
            "withdrawal.created",
            "withdrawal.processing",
            "withdrawal.completed",
            "withdrawal.failed",
            "withdrawal.cancelled",
            "withdrawal.completion_rewound"
    );

    /** Canonical payment channel deposit webhook event types (3). */
    public static final List<String> PAYMENT_CHANNEL_WEBHOOK_EVENTS = List.of(
            "payment_channel.deposit.confirming",
            "payment_channel.deposit.reorged",
            "payment_channel.deposit.confirmed"
    );

    /** All 18 canonical Paymos webhook event types. */
    public static final List<String> WEBHOOK_EVENTS = List.of(
            "invoice.awaiting_payment",
            "invoice.confirming",
            "invoice.underpaid_waiting",
            "invoice.paid",
            "invoice.paid_over",
            "invoice.underpaid",
            "invoice.expired",
            "invoice.cancelled",
            "invoice.paid_late",
            "withdrawal.created",
            "withdrawal.processing",
            "withdrawal.completed",
            "withdrawal.failed",
            "withdrawal.cancelled",
            "withdrawal.completion_rewound",
            "payment_channel.deposit.confirming",
            "payment_channel.deposit.reorged",
            "payment_channel.deposit.confirmed"
    );

    private static final Set<String> STABLECOIN_SET = Set.copyOf(STABLECOINS);
    private static final Set<String> GOLD_BACKED_SET = Set.copyOf(GOLD_BACKED_ASSETS);
    private static final Set<String> DEPOSIT_NETWORK_SET = Set.copyOf(DEPOSIT_NETWORKS);
    private static final Set<String> WITHDRAWAL_NETWORK_SET = Set.copyOf(WITHDRAWAL_NETWORKS);
    private static final Set<String> DEPOSIT_ONLY_NETWORK_SET = Set.copyOf(DEPOSIT_ONLY_NETWORKS);
    private static final Set<String> WEBHOOK_EVENT_SET = Set.copyOf(WEBHOOK_EVENTS);

    private PaymosConstants() {
    }

    /** Returns {@code true} if {@code symbol} is one of the 4 Paymos stablecoins. */
    public static boolean isStablecoin(String symbol) {
        return symbol != null && STABLECOIN_SET.contains(symbol.trim().toUpperCase(Locale.ROOT));
    }

    /** Returns {@code true} if {@code symbol} is the gold-backed asset ({@code XAUT}). */
    public static boolean isGoldBackedAsset(String symbol) {
        return symbol != null && GOLD_BACKED_SET.contains(symbol.trim().toUpperCase(Locale.ROOT));
    }

    /** Returns {@code true} if {@code symbol} is one of the 5 supported Paymos crypto assets. */
    public static boolean isCryptoAsset(String symbol) {
        return symbol != null && CRYPTO_ASSET_DECIMALS.containsKey(symbol.trim().toUpperCase(Locale.ROOT));
    }

    /** Returns {@code true} if {@code code} is one of the 45 supported ISO 4217 fiat currencies. */
    public static boolean isFiatCurrency(String code) {
        return code != null && FIAT_CURRENCIES.containsKey(code.trim().toUpperCase(Locale.ROOT));
    }

    /** Returns {@code true} if {@code code} is either a supported crypto asset or one of the 45 fiat currencies. */
    public static boolean isSupportedInvoiceCurrency(String code) {
        return isCryptoAsset(code) || isFiatCurrency(code);
    }

    /**
     * Returns the exact invoice decimal precision for a supported Paymos crypto or fiat currency.
     *
     * @throws IllegalArgumentException if currency is unsupported
     */
    public static int getCurrencyDecimals(String currency) {
        if (currency == null || currency.isBlank()) {
            throw new IllegalArgumentException("Currency code is required.");
        }
        String normalized = currency.trim().toUpperCase(Locale.ROOT);
        Integer crypto = CRYPTO_ASSET_DECIMALS.get(normalized);
        if (crypto != null) {
            return crypto;
        }
        Integer fiat = FIAT_CURRENCIES.get(normalized);
        if (fiat != null) {
            return fiat;
        }
        throw new IllegalArgumentException("Unsupported Paymos currency: " + normalized);
    }

    /**
     * Validates a decimal invoice amount string against the supported currency's minor-unit precision.
     *
     * @return trimmed normalized decimal string
     * @throws IllegalArgumentException if amount is non-positive, malformed, or exceeds allowed decimal places
     */
    public static String validateInvoiceAmount(String rawAmount, String currency) {
        int maxDecimals = getCurrencyDecimals(currency);
        if (rawAmount == null || rawAmount.isBlank()) {
            throw new IllegalArgumentException("Invoice amount is required.");
        }
        String trimmed = rawAmount.trim();
        if (!STRICT_DECIMAL_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException("Amount must be a positive decimal number (for example 10.00).");
        }
        int dot = trimmed.indexOf('.');
        int decimals = dot < 0 ? 0 : trimmed.length() - dot - 1;
        if (decimals > maxDecimals) {
            throw new IllegalArgumentException(
                    "Currency " + currency.trim().toUpperCase(Locale.ROOT)
                            + " supports at most " + maxDecimals + " decimal places.");
        }
        BigDecimal parsed = new BigDecimal(trimmed);
        if (parsed.compareTo(BigDecimal.ZERO) <= 0) {
            throw new IllegalArgumentException("Invoice amount must be greater than zero.");
        }
        return trimmed;
    }

    /**
     * Validates an invoice identifier or external order identifier before sending to the API.
     * Explicitly rejects path dot-segments ({@code "."} and {@code ".."}).
     */
    public static String validateSafeIdentifier(String value, String label) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(label + " is required.");
        }
        String trimmed = value.trim();
        if (".".equals(trimmed) || "..".equals(trimmed)) {
            throw new IllegalArgumentException(label + " must not be a dot path segment.");
        }
        if (!SAFE_IDENTIFIER_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException(
                    label + " must be 1-128 characters using letters, digits, '-', '_', '.', or ':'.");
        }
        return trimmed;
    }

    /** Returns {@code true} if {@code network} is one of the 13 supported mainnet deposit networks. */
    public static boolean isDepositNetwork(String network) {
        return network != null && DEPOSIT_NETWORK_SET.contains(network.trim().toUpperCase(Locale.ROOT));
    }

    /** Returns {@code true} if {@code network} is one of the 11 supported mainnet withdrawal networks. */
    public static boolean isWithdrawalNetwork(String network) {
        return network != null && WITHDRAWAL_NETWORK_SET.contains(network.trim().toUpperCase(Locale.ROOT));
    }

    /** Returns {@code true} if {@code network} is deposit-only ({@code NEAR} or {@code SUI}). */
    public static boolean isDepositOnlyNetwork(String network) {
        return network != null && DEPOSIT_ONLY_NETWORK_SET.contains(network.trim().toUpperCase(Locale.ROOT));
    }

    /** Returns {@code true} if {@code eventType} is one of the 18 canonical Paymos webhook event types. */
    public static boolean isWebhookEventType(String eventType) {
        return eventType != null && WEBHOOK_EVENT_SET.contains(eventType.trim());
    }

    /** Returns {@code true} if {@code host} is {@code paymos.io} or a valid {@code *.paymos.io} subdomain. */
    public static boolean isAllowedPaymosHost(String host) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        String lower = host.trim().toLowerCase(Locale.ROOT);
        if (lower.startsWith(".") || lower.endsWith(".") || lower.contains("..")) {
            return false;
        }
        for (int i = 0; i < lower.length(); i++) {
            char c = lower.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.';
            if (!ok) {
                return false;
            }
        }
        for (String label : lower.split("\\.", -1)) {
            if (label.isEmpty() || label.length() > 63 || label.startsWith("-") || label.endsWith("-")) {
                return false;
            }
        }
        return "paymos.io".equals(lower) || lower.endsWith(".paymos.io");
    }

    /**
     * Strictly validates a hosted checkout {@code payment_url} returned by the Paymos Merchant API.
     *
     * <p>Accepts ONLY exact canonical checkout routes:
     * <ul>
     *   <li>{@code https://checkout.paymos.io/invoice/{safeId}}</li>
     *   <li>{@code https://pay.paymos.io/i/{safeId}}</li>
     * </ul>
     * with no userinfo ({@code @}), explicit port, query string, fragment, percent-encoding,
     * traversal segments, or arbitrary paths.
     *
     * @throws IllegalArgumentException if unsafe or malformed
     */
    public static URI validateCheckoutUrl(String url) {
        if (url == null || url.isEmpty() || url.length() > MAX_URL_LENGTH) {
            throw new IllegalArgumentException("Checkout payment_url must be a non-empty URL up to 2048 characters.");
        }
        if (containsDisallowedAsciiUrlChar(url) || url.indexOf('\\') >= 0) {
            throw new IllegalArgumentException("Checkout payment_url contains disallowed characters.");
        }
        final URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Checkout payment_url is not a valid URI.");
        }
        if (!uri.isAbsolute() || uri.getScheme() == null || !"https".equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalArgumentException("Checkout payment_url must use https://.");
        }
        String rawAuthority = uri.getRawAuthority();
        if (rawAuthority == null || rawAuthority.isEmpty()
                || uri.getRawUserInfo() != null
                || rawAuthority.indexOf('@') >= 0
                || rawAuthority.indexOf(':') >= 0
                || uri.getPort() != -1) {
            throw new IllegalArgumentException("Checkout payment_url must not contain credentials or explicit ports.");
        }
        if (uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new IllegalArgumentException("Checkout payment_url must not contain query parameters or fragments.");
        }
        String host = uri.getHost();
        if (host == null || !rawAuthority.equalsIgnoreCase(host)) {
            throw new IllegalArgumentException("Checkout payment_url host is invalid.");
        }
        String lowerHost = host.toLowerCase(Locale.ROOT);
        String rawPath = uri.getRawPath();
        if (rawPath == null || rawPath.isEmpty()) {
            throw new IllegalArgumentException("Checkout payment_url must include a canonical checkout path.");
        }
        final String expectedPrefix;
        if ("checkout.paymos.io".equals(lowerHost)) {
            expectedPrefix = "/invoice/";
        } else if ("pay.paymos.io".equals(lowerHost)) {
            expectedPrefix = "/i/";
        } else {
            throw new IllegalArgumentException(
                    "Checkout payment_url host must be checkout.paymos.io or pay.paymos.io.");
        }
        if (!rawPath.startsWith(expectedPrefix)) {
            throw new IllegalArgumentException(
                    "Checkout payment_url path must start with " + expectedPrefix + ".");
        }
        String idSegment = rawPath.substring(expectedPrefix.length());
        if (idSegment.isEmpty()
                || idSegment.indexOf('/') >= 0
                || idSegment.indexOf('%') >= 0
                || ".".equals(idSegment)
                || "..".equals(idSegment)
                || idSegment.contains("..")
                || !CHECKOUT_ID_PATTERN.matcher(idSegment).matches()) {
            throw new IllegalArgumentException(
                    "Checkout payment_url must contain a single safe invoice identifier segment.");
        }
        return uri;
    }

    /** Returns {@code true} if {@code url} passes {@link #validateCheckoutUrl(String)}. */
    public static boolean isAllowedCheckoutUrl(String url) {
        try {
            validateCheckoutUrl(url);
            return true;
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    /**
     * Validates an API base origin URL (HTTPS-only in production; loopback HTTP permitted only in tests).
     *
     * @param baseUrl candidate base URL
     * @param allowLoopbackHttp whether {@code http://127.0.0.1} / {@code http://localhost} is allowed for tests
     * @return normalized base URL without trailing slash
     */
    public static String validateApiBaseUrl(String baseUrl, boolean allowLoopbackHttp) {
        if (baseUrl == null || baseUrl.isEmpty() || baseUrl.length() > MAX_URL_LENGTH) {
            throw new IllegalArgumentException("API base URL is required.");
        }
        if (containsDisallowedAsciiUrlChar(baseUrl) || baseUrl.indexOf('\\') >= 0) {
            throw new IllegalArgumentException("API base URL contains disallowed characters.");
        }
        final URI uri;
        try {
            uri = URI.create(baseUrl);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("API base URL is not a valid URI.");
        }
        String rawAuthority = uri.getRawAuthority();
        if (!uri.isAbsolute() || uri.getHost() == null || rawAuthority == null || rawAuthority.isEmpty()) {
            throw new IllegalArgumentException("API base URL must be an absolute origin.");
        }
        if (uri.getRawUserInfo() != null
                || rawAuthority.indexOf('@') >= 0
                || uri.getRawQuery() != null
                || uri.getRawFragment() != null) {
            throw new IllegalArgumentException("API base URL must not contain credentials, query, or fragment.");
        }
        if (rawAuthority.endsWith(":") || hasMalformedPortSyntax(rawAuthority)) {
            throw new IllegalArgumentException("API base URL contains malformed port syntax.");
        }
        String rawPath = uri.getRawPath();
        if (rawPath != null && !rawPath.isEmpty() && !"/".equals(rawPath)) {
            throw new IllegalArgumentException("API base URL must be an origin without a path.");
        }
        int port = uri.getPort();
        if (port != -1 && (port < 1 || port > 65535)) {
            throw new IllegalArgumentException("API base URL port is out of range.");
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        boolean isLoopback = "localhost".equals(host) || "127.0.0.1".equals(host) || "[::1]".equals(host);
        if (!"https".equals(scheme) && !(allowLoopbackHttp && "http".equals(scheme) && isLoopback)) {
            throw new IllegalArgumentException("API base URL must use https://.");
        }
        return baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
    }

    private static boolean hasMalformedPortSyntax(String rawAuthority) {
        if (rawAuthority.startsWith("[")) {
            int close = rawAuthority.indexOf(']');
            if (close < 0) {
                return true;
            }
            if (close == rawAuthority.length() - 1) {
                return false;
            }
            if (rawAuthority.charAt(close + 1) != ':') {
                return true;
            }
            return !isNonEmptyAsciiDigits(rawAuthority, close + 2);
        }
        int colon = rawAuthority.indexOf(':');
        if (colon < 0) {
            return false;
        }
        if (rawAuthority.indexOf(':', colon + 1) >= 0) {
            return true;
        }
        return !isNonEmptyAsciiDigits(rawAuthority, colon + 1);
    }

    private static boolean isNonEmptyAsciiDigits(String value, int start) {
        if (start >= value.length()) {
            return false;
        }
        for (int i = start; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static boolean containsDisallowedAsciiUrlChar(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x21 || c >= 0x7F) {
                return true;
            }
        }
        return false;
    }
}
