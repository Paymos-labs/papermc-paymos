package io.paymos.papermc.config;

import io.paymos.papermc.core.PaymosConstants;
import io.paymos.papermc.core.PaymosRedactor;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.Function;
import org.bukkit.configuration.ConfigurationSection;

/**
 * Immutable configuration snapshot loaded from {@code config.yml} with environment variable
 * override precedence.
 *
 * <p>Non-blank environment variables always take precedence over {@code config.yml} values so
 * server operators can keep API and webhook secrets off disk. Secret values are never emitted
 * by {@link #toString()} or {@link #toSafeSummary()}.
 */
public final class PaymosConfig {

    public static final String ENV_BASE_URL = "PAYMOS_BASE_URL";
    public static final String ENV_TIMEOUT_SECONDS = "PAYMOS_TIMEOUT_SECONDS";
    public static final String ENV_PROJECT_ID = "PAYMOS_PROJECT_ID";
    public static final String ENV_API_KEY = "PAYMOS_API_KEY";
    public static final String ENV_API_SECRET = "PAYMOS_API_SECRET";
    public static final String ENV_PAYOUT_API_KEY = "PAYMOS_PAYOUT_API_KEY";
    public static final String ENV_PAYOUT_API_SECRET = "PAYMOS_PAYOUT_API_SECRET";
    public static final String ENV_WEBHOOK_SECRET = "PAYMOS_WEBHOOK_SECRET";
    public static final String ENV_PREVIOUS_WEBHOOK_SECRET = "PAYMOS_PREVIOUS_WEBHOOK_SECRET";

    private final String baseUrl;
    private final int timeoutSeconds;
    private final String projectId;
    private final String apiKey;
    private final String apiSecret;
    private final String payoutApiKey;
    private final String payoutApiSecret;
    private final String webhookSecret;
    private final String previousWebhookSecret;
    private final boolean envOverridesUsed;

    public PaymosConfig(
            String baseUrl,
            int timeoutSeconds,
            String projectId,
            String apiKey,
            String apiSecret,
            String payoutApiKey,
            String payoutApiSecret,
            String webhookSecret,
            String previousWebhookSecret,
            boolean envOverridesUsed
    ) {
        this.baseUrl = PaymosConstants.validateApiBaseUrl(baseUrl, false);
        if (timeoutSeconds < PaymosConstants.MIN_TIMEOUT_SECONDS
                || timeoutSeconds > PaymosConstants.MAX_TIMEOUT_SECONDS) {
            throw new IllegalArgumentException(
                    "timeout-seconds must be between "
                            + PaymosConstants.MIN_TIMEOUT_SECONDS
                            + " and "
                            + PaymosConstants.MAX_TIMEOUT_SECONDS + ".");
        }
        this.timeoutSeconds = timeoutSeconds;
        this.projectId = normalizeOptional(projectId);
        this.apiKey = normalizeOptional(apiKey);
        this.apiSecret = normalizeOptional(apiSecret);
        this.payoutApiKey = normalizeOptional(payoutApiKey);
        this.payoutApiSecret = normalizeOptional(payoutApiSecret);
        this.webhookSecret = normalizeOptional(webhookSecret);
        this.previousWebhookSecret = normalizeOptional(previousWebhookSecret);
        this.envOverridesUsed = envOverridesUsed;
    }

    /** Loads configuration from a PaperMC {@link ConfigurationSection} using {@link System#getenv(String)}. */
    public static PaymosConfig load(ConfigurationSection yaml) {
        return load(yaml, System::getenv);
    }

    /** Loads configuration from a PaperMC {@link ConfigurationSection} with an injectable env lookup. */
    public static PaymosConfig load(ConfigurationSection yaml, Function<String, String> envLookup) {
        Objects.requireNonNull(envLookup, "envLookup");

        EnvPick baseUrlPick = pickString(ENV_BASE_URL, yaml == null ? null : yaml.getString("base-url"),
                PaymosConstants.API_BASE_URL, envLookup);
        EnvPick projectIdPick = pickString(ENV_PROJECT_ID, yaml == null ? null : yaml.getString("project-id"),
                "", envLookup);
        EnvPick apiKeyPick = pickString(ENV_API_KEY, yaml == null ? null : yaml.getString("api-key"),
                "", envLookup);
        EnvPick apiSecretPick = pickString(ENV_API_SECRET, yaml == null ? null : yaml.getString("api-secret"),
                "", envLookup);
        EnvPick payoutKeyPick = pickString(ENV_PAYOUT_API_KEY, yaml == null ? null : yaml.getString("payout-api-key"),
                "", envLookup);
        EnvPick payoutSecretPick = pickString(ENV_PAYOUT_API_SECRET, yaml == null ? null : yaml.getString("payout-api-secret"),
                "", envLookup);
        EnvPick webhookSecretPick = pickString(ENV_WEBHOOK_SECRET, yaml == null ? null : yaml.getString("webhook-secret"),
                "", envLookup);
        EnvPick prevWebhookPick = pickString(ENV_PREVIOUS_WEBHOOK_SECRET, yaml == null ? null : yaml.getString("previous-webhook-secret"),
                "", envLookup);

        int timeoutVal = yaml == null
                ? PaymosConstants.DEFAULT_TIMEOUT_SECONDS
                : yaml.getInt("timeout-seconds", PaymosConstants.DEFAULT_TIMEOUT_SECONDS);
        boolean timeoutFromEnv = false;
        String envTimeout = envLookup.apply(ENV_TIMEOUT_SECONDS);
        if (envTimeout != null && !envTimeout.isBlank()) {
            try {
                timeoutVal = Integer.parseInt(envTimeout.trim());
                timeoutFromEnv = true;
            } catch (NumberFormatException ex) {
                throw new IllegalArgumentException(ENV_TIMEOUT_SECONDS + " must be an integer between "
                        + PaymosConstants.MIN_TIMEOUT_SECONDS + " and " + PaymosConstants.MAX_TIMEOUT_SECONDS + ".");
            }
        }

        boolean anyEnv = baseUrlPick.fromEnv()
                || timeoutFromEnv
                || projectIdPick.fromEnv()
                || apiKeyPick.fromEnv()
                || apiSecretPick.fromEnv()
                || payoutKeyPick.fromEnv()
                || payoutSecretPick.fromEnv()
                || webhookSecretPick.fromEnv()
                || prevWebhookPick.fromEnv();

        return new PaymosConfig(
                baseUrlPick.value(),
                timeoutVal,
                projectIdPick.value(),
                apiKeyPick.value(),
                apiSecretPick.value(),
                payoutKeyPick.value(),
                payoutSecretPick.value(),
                webhookSecretPick.value(),
                prevWebhookPick.value(),
                anyEnv
        );
    }

    public String baseUrl() {
        return baseUrl;
    }

    public int timeoutSeconds() {
        return timeoutSeconds;
    }

    public Duration timeout() {
        return Duration.ofSeconds(timeoutSeconds);
    }

    public String projectId() {
        return projectId;
    }

    public String apiKey() {
        return apiKey;
    }

    public String apiSecret() {
        return apiSecret;
    }

    public String payoutApiKey() {
        return payoutApiKey;
    }

    public String payoutApiSecret() {
        return payoutApiSecret;
    }

    public String webhookSecret() {
        return webhookSecret;
    }

    public String previousWebhookSecret() {
        return previousWebhookSecret;
    }

    public boolean hasPaymentCredentials() {
        return !apiKey.isEmpty() && !apiSecret.isEmpty();
    }

    public boolean hasPayoutCredentials() {
        return !payoutApiKey.isEmpty() && !payoutApiSecret.isEmpty();
    }

    public boolean hasWebhookSecret() {
        return !webhookSecret.isEmpty() || !previousWebhookSecret.isEmpty();
    }

    public boolean envOverridesUsed() {
        return envOverridesUsed;
    }

    /** Returns ordered non-blank webhook signing secrets (primary first, then optional previous rotation secret). */
    public List<String> webhookSecrets() {
        List<String> secrets = new ArrayList<>(2);
        if (!webhookSecret.isEmpty()) {
            secrets.add(webhookSecret);
        }
        if (!previousWebhookSecret.isEmpty()) {
            secrets.add(previousWebhookSecret);
        }
        return List.copyOf(secrets);
    }

    /**
     * Returns a human-readable operational summary safe for console logging and admin reload messages.
     * Guaranteed to contain zero API secrets or webhook secrets.
     */
    public String toSafeSummary() {
        String paymentSummary = summarizeKey(apiKey, apiSecret);
        String payoutSummary = summarizeKey(payoutApiKey, payoutApiSecret);
        String projectSummary = projectId.isEmpty() ? "(not set)" : PaymosRedactor.sanitizeForDisplay(projectId);
        int webhookCount = webhookSecrets().size();
        return "baseUrl=" + baseUrl
                + ", timeout=" + timeoutSeconds + "s"
                + ", project=" + projectSummary
                + ", paymentKey=" + paymentSummary
                + ", payoutKey=" + payoutSummary
                + ", webhookSecrets=" + webhookCount
                + (envOverridesUsed ? " (env overrides active)" : "");
    }

    @Override
    public String toString() {
        return "PaymosConfig{" + toSafeSummary() + "}";
    }

    private static String summarizeKey(String key, String secret) {
        if (key.isEmpty() && secret.isEmpty()) {
            return "not configured";
        }
        if (key.isEmpty() || secret.isEmpty()) {
            return "incomplete";
        }
        try {
            PaymosRedactor.KeyMetadata meta = PaymosRedactor.classifyApiKey(key);
            return meta.maskedKey() + " [" + meta.role().displayName() + "/" + meta.environment().displayName() + "]";
        } catch (IllegalArgumentException ex) {
            return "invalid key prefix";
        }
    }

    private record EnvPick(String value, boolean fromEnv) {
    }

    private static EnvPick pickString(
            String envName,
            String yamlValue,
            String defaultValue,
            Function<String, String> envLookup
    ) {
        String envVal = envLookup.apply(envName);
        if (envVal != null && !envVal.isBlank()) {
            return new EnvPick(envVal.trim(), true);
        }
        if (yamlValue != null && !yamlValue.isBlank()) {
            return new EnvPick(yamlValue.trim(), false);
        }
        return new EnvPick(defaultValue, false);
    }

    private static String normalizeOptional(String value) {
        return value == null ? "" : value.trim();
    }
}
