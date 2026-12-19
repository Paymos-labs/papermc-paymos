package io.paymos.papermc;

import io.paymos.papermc.command.PaymosCommand;
import io.paymos.papermc.config.PaymosConfig;
import io.paymos.papermc.core.PaymosClient;
import io.paymos.papermc.core.PaymosConstants;
import io.paymos.papermc.core.PaymosRedactor;
import io.paymos.papermc.core.PaymosWebhookVerifier;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import net.kyori.adventure.text.Component;
import org.bukkit.command.CommandSender;
import org.bukkit.command.PluginCommand;
import org.bukkit.entity.Player;
import org.bukkit.plugin.IllegalPluginAccessException;
import org.bukkit.plugin.java.JavaPlugin;

/**
 * Official PaperMC 1.21+ plugin entrypoint for Paymos custodial crypto payments.
 *
 * <p>Provides {@code /paymos} operator commands (running all network I/O asynchronously off the
 * main server tick thread) and exposes a public Java 21 API ({@link #getPaymentClient()},
 * {@link #getPayoutClient()}, and {@link #verifyWebhook(String, byte[])}) for other PaperMC
 * plugins that integrate with Paymos.
 */
public final class PaymosPlugin extends JavaPlugin implements PaymosCommand.RuntimeBridge {

    private record RuntimeState(
            PaymosConfig config,
            PaymosClient paymentClient,
            PaymosClient payoutClient
    ) {
        void closeClients() {
            if (paymentClient != null) {
                paymentClient.close();
            }
            if (payoutClient != null) {
                payoutClient.close();
            }
        }
    }

    private final AtomicReference<RuntimeState> stateRef = new AtomicReference<>();
    private volatile boolean shuttingDown;

    @Override
    public void onEnable() {
        shuttingDown = false;
        saveDefaultConfig();
        PaymosCommand.ReloadResult loaded = reloadConfigSafely();
        if (loaded.success()) {
            getLogger().info("PaymosPayments v" + PaymosConstants.PLUGIN_VERSION + " enabled (" + loaded.safeSummary() + ").");
        } else {
            getLogger().warning("PaymosPayments enabled with invalid configuration: " + loaded.safeSummary());
        }

        PluginCommand command = getCommand("paymos");
        if (command != null) {
            PaymosCommand executor = new PaymosCommand(this, this::dispatchMessageSafely);
            command.setExecutor(executor);
            command.setTabCompleter(executor);
        } else {
            getLogger().severe("Failed to bind /paymos command declared in plugin.yml.");
        }
    }

    @Override
    public synchronized void onDisable() {
        shuttingDown = true;
        RuntimeState previous = stateRef.getAndSet(null);
        if (previous != null) {
            previous.closeClients();
        }
        getLogger().info("PaymosPayments disabled cleanly.");
    }

    /** Returns the current immutable configuration snapshot (never exposes secrets in {@code toString()}). */
    public Optional<PaymosConfig> getPaymosConfig() {
        RuntimeState current = stateRef.get();
        return current == null ? Optional.empty() : Optional.of(current.config());
    }

    /** Returns the configured async Payment client ({@code pk_live_*} or {@code pk_test_*}), if active. */
    public Optional<PaymosClient> getPaymentClient() {
        RuntimeState current = stateRef.get();
        return current == null ? Optional.empty() : Optional.ofNullable(current.paymentClient());
    }

    /** Returns the configured async Payout client ({@code rk_live_*} or {@code rk_test_*}), if active. */
    public Optional<PaymosClient> getPayoutClient() {
        RuntimeState current = stateRef.get();
        return current == null ? Optional.empty() : Optional.ofNullable(current.payoutClient());
    }

    /**
     * Verifies a Paymos {@code X-Webhook-Signature} header against the configured primary and
     * optional previous rotation webhook secrets using constant-time HMAC-SHA256 verification.
     */
    public PaymosWebhookVerifier.VerificationResult verifyWebhook(String signatureHeader, byte[] rawBody) {
        RuntimeState current = stateRef.get();
        if (current == null || !current.config().hasWebhookSecret()) {
            return PaymosWebhookVerifier.VerificationResult.fail(
                    PaymosWebhookVerifier.FailureReason.EMPTY_SECRET,
                    "Webhook signing secret is not configured.",
                    null
            );
        }
        return PaymosWebhookVerifier.verify(
                current.config().webhookSecrets(),
                signatureHeader,
                rawBody,
                Instant.now().getEpochSecond(),
                PaymosConstants.DEFAULT_WEBHOOK_TOLERANCE_SECONDS
        );
    }

    @Override
    public Optional<PaymosClient> paymentClient() {
        return getPaymentClient();
    }

    @Override
    public Optional<PaymosClient> payoutClient() {
        return getPayoutClient();
    }

    @Override
    public Optional<PaymosClient> anySignedClient() {
        Optional<PaymosClient> payment = getPaymentClient();
        return payment.isPresent() ? payment : getPayoutClient();
    }

    @Override
    public String defaultProjectId() {
        RuntimeState current = stateRef.get();
        return current == null ? "" : current.config().projectId();
    }

    @Override
    public synchronized PaymosCommand.ReloadResult reloadConfigSafely() {
        if (shuttingDown) {
            return new PaymosCommand.ReloadResult(false, "Plugin is shutting down.");
        }
        reloadConfig();
        final PaymosConfig config;
        try {
            config = PaymosConfig.load(getConfig());
        } catch (IllegalArgumentException ex) {
            String safeReason = PaymosRedactor.sanitizeForDisplay(
                    "Invalid configuration values; verify base-url uses https:// and timeout-seconds is 1..120.");
            getLogger().warning(safeReason);
            return new PaymosCommand.ReloadResult(false, safeReason);
        }

        PaymosClient newPayment = null;
        PaymosClient newPayout = null;
        if (config.hasPaymentCredentials()) {
            try {
                PaymosRedactor.KeyMetadata meta = PaymosRedactor.classifyApiKey(config.apiKey());
                if (meta.role() == PaymosRedactor.KeyRole.PAYMENT) {
                    newPayment = new PaymosClient(config.apiKey(), config.apiSecret(), config.baseUrl(), config.timeout());
                } else {
                    getLogger().warning("Configured api-key does not have a Payment prefix (pk_live_* or pk_test_*).");
                }
            } catch (IllegalArgumentException ex) {
                getLogger().warning("Configured Payment API credentials failed validation; Payment client disabled.");
            }
        }
        if (config.hasPayoutCredentials()) {
            try {
                PaymosRedactor.KeyMetadata meta = PaymosRedactor.classifyApiKey(config.payoutApiKey());
                if (meta.role() == PaymosRedactor.KeyRole.PAYOUT) {
                    newPayout = new PaymosClient(
                            config.payoutApiKey(), config.payoutApiSecret(), config.baseUrl(), config.timeout());
                } else {
                    getLogger().warning("Configured payout-api-key does not have a Payout prefix (rk_live_* or rk_test_*).");
                }
            } catch (IllegalArgumentException ex) {
                getLogger().warning("Configured Payout API credentials failed validation; Payout client disabled.");
            }
        }

        RuntimeState next = new RuntimeState(config, newPayment, newPayout);
        RuntimeState previous = stateRef.getAndSet(next);
        if (previous != null) {
            previous.closeClients();
        }
        String summary = config.toSafeSummary();
        getLogger().info("Paymos configuration active: " + summary);
        return new PaymosCommand.ReloadResult(true, summary);
    }

    private void dispatchMessageSafely(CommandSender sender, Component message) {
        Objects.requireNonNull(sender, "sender");
        Objects.requireNonNull(message, "message");
        if (shuttingDown || !isEnabled()) {
            return;
        }
        if (getServer().isPrimaryThread()) {
            deliverIfReachable(sender, message);
            return;
        }
        try {
            getServer().getGlobalRegionScheduler().execute(this, () -> {
                if (shuttingDown || !isEnabled()) {
                    return;
                }
                deliverIfReachable(sender, message);
            });
        } catch (IllegalPluginAccessException | IllegalStateException | IllegalArgumentException ignored) {
            // Plugin disabled or scheduler unavailable between async completion and main-thread dispatch.
        }
    }

    private static void deliverIfReachable(CommandSender sender, Component message) {
        if (sender instanceof Player player && !player.isOnline()) {
            return;
        }
        sender.sendMessage(message);
    }
}
