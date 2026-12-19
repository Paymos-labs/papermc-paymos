package io.paymos.papermc.command;

import io.paymos.papermc.core.PaymosClient;
import io.paymos.papermc.core.PaymosConstants;
import io.paymos.papermc.core.PaymosProblemDetails;
import io.paymos.papermc.core.PaymosRedactor;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletionException;
import java.util.function.BiConsumer;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.event.ClickEvent;
import net.kyori.adventure.text.event.HoverEvent;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.format.TextDecoration;
import org.bukkit.command.Command;
import org.bukkit.command.CommandExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.command.TabCompleter;
import org.bukkit.entity.Player;

/**
 * PaperMC {@code /paymos} command handler and tab completer.
 *
 * <p>All network operations run asynchronously via {@link PaymosClient} off the server tick thread,
 * and chat messages are delivered safely via the configured main-thread message dispatcher using
 * Kyori Adventure {@link Component}s.
 */
public final class PaymosCommand implements CommandExecutor, TabCompleter {

    public static final String PERM_USE = "paymos.use";
    public static final String PERM_INVOICE = "paymos.invoice";
    public static final String PERM_BALANCE = "paymos.balance";
    public static final String PERM_ADMIN = "paymos.admin";

    private static final long CLOCK_SKEW_WARN_SECONDS = 30L;
    private static final List<String> POPULAR_CURRENCIES = List.of(
            "USD", "EUR", "GBP", "USDT", "USDC", "USD1", "DAI", "XAUT"
    );

    /** Abstraction over plugin state & async clients for clean decoupling and unit testing. */
    public interface RuntimeBridge {
        Optional<PaymosClient> paymentClient();

        Optional<PaymosClient> payoutClient();

        Optional<PaymosClient> anySignedClient();

        String defaultProjectId();

        ReloadResult reloadConfigSafely();
    }

    /** Outcome of reloading plugin configuration (guaranteed free of secrets). */
    public record ReloadResult(boolean success, String safeSummary) {
    }

    private final RuntimeBridge runtime;
    private final BiConsumer<CommandSender, Component> messageDispatcher;

    public PaymosCommand(RuntimeBridge runtime, BiConsumer<CommandSender, Component> messageDispatcher) {
        this.runtime = Objects.requireNonNull(runtime, "runtime");
        this.messageDispatcher = Objects.requireNonNull(messageDispatcher, "messageDispatcher");
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!sender.hasPermission(PERM_USE)) {
            send(sender, errorMsg("You do not have permission (" + PERM_USE + ") to use /paymos."));
            return true;
        }

        if (args == null || args.length == 0 || "help".equalsIgnoreCase(args[0])) {
            sendHelp(sender);
            return true;
        }

        String sub = args[0].toLowerCase(Locale.ROOT);
        switch (sub) {
            case "time" -> handleTime(sender);
            case "invoice" -> handleInvoice(sender, args);
            case "status" -> handleStatus(sender, args);
            case "balances" -> handleBalances(sender);
            case "reload" -> handleReload(sender);
            default -> {
                send(sender, errorMsg("Unknown subcommand. Run /paymos help for usage."));
            }
        }
        return true;
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
        if (!sender.hasPermission(PERM_USE) || args == null || args.length == 0) {
            return List.of();
        }
        if (args.length == 1) {
            List<String> candidates = new ArrayList<>();
            candidates.add("help");
            candidates.add("time");
            candidates.add("status");
            if (sender.hasPermission(PERM_INVOICE)) {
                candidates.add("invoice");
            }
            if (sender.hasPermission(PERM_BALANCE)) {
                candidates.add("balances");
            }
            if (sender.hasPermission(PERM_ADMIN)) {
                candidates.add("reload");
            }
            return filterPrefix(candidates, args[0]);
        }
        if ("invoice".equalsIgnoreCase(args[0]) && sender.hasPermission(PERM_INVOICE)) {
            if (args.length == 2) {
                return filterPrefix(List.of("10.00", "25.00", "50.00", "100.00"), args[1]);
            }
            if (args.length == 3) {
                List<String> currencies = new ArrayList<>(POPULAR_CURRENCIES);
                for (String fiat : PaymosConstants.FIAT_CURRENCIES.keySet()) {
                    if (!currencies.contains(fiat)) {
                        currencies.add(fiat);
                    }
                }
                return filterPrefix(currencies, args[2]);
            }
            if (args.length == 5) {
                return filterPrefix(PaymosConstants.DEPOSIT_NETWORKS, args[4]);
            }
        }
        return List.of();
    }

    private void handleTime(CommandSender sender) {
        Optional<PaymosClient> clientOpt = runtime.anySignedClient();
        if (clientOpt.isEmpty()) {
            send(sender, errorMsg("Paymos API credentials are not configured. Set PAYMOS_API_KEY and PAYMOS_API_SECRET (or config.yml) and run /paymos reload."));
            return;
        }
        send(sender, infoMsg("Checking signed Paymos server time..."));
        clientOpt.get().getServerTimeAsync().whenComplete((result, throwable) -> {
            if (throwable != null) {
                send(sender, formatFailure("Time check failed", throwable));
                return;
            }
            long absSkew = Math.abs(result.skewSeconds());
            boolean warn = absSkew > CLOCK_SKEW_WARN_SECONDS;
            Component msg = prefix()
                    .append(Component.text("Server time: ", NamedTextColor.GRAY))
                    .append(Component.text(Long.toString(result.serverTime()), NamedTextColor.WHITE))
                    .append(Component.text(" | Local: ", NamedTextColor.GRAY))
                    .append(Component.text(Long.toString(result.localTime()), NamedTextColor.WHITE))
                    .append(Component.text(" | Skew: ", NamedTextColor.GRAY))
                    .append(Component.text(
                            (result.skewSeconds() >= 0 ? "+" : "") + result.skewSeconds() + "s",
                            warn ? NamedTextColor.RED : NamedTextColor.GREEN))
                    .append(Component.text(" (" + result.elapsedMillis() + "ms)", NamedTextColor.DARK_GRAY));
            if (warn) {
                msg = msg.append(Component.newline())
                        .append(Component.text(
                                "Warning: clock skew exceeds " + CLOCK_SKEW_WARN_SECONDS
                                        + "s; sync server NTP to avoid HMAC timestamp rejections.",
                                NamedTextColor.YELLOW));
            }
            send(sender, msg);
        });
    }

    private void handleInvoice(CommandSender sender, String[] args) {
        if (!sender.hasPermission(PERM_INVOICE)) {
            send(sender, errorMsg("You do not have permission (" + PERM_INVOICE + ") to create invoices."));
            return;
        }
        if (args.length < 3 || args.length > 5) {
            send(sender, errorMsg("Usage: /paymos invoice <amount> <fiat_or_asset> [order_id] [network]"));
            return;
        }
        Optional<PaymosClient> clientOpt = runtime.paymentClient();
        if (clientOpt.isEmpty()) {
            send(sender, errorMsg("Payment credentials (pk_live_* or pk_test_*) are not configured. Set PAYMOS_API_KEY and PAYMOS_API_SECRET and run /paymos reload."));
            return;
        }
        String projectId = runtime.defaultProjectId();
        if (projectId == null || projectId.isBlank()) {
            send(sender, errorMsg("Default project-id is not configured. Set PAYMOS_PROJECT_ID or project-id in config.yml and run /paymos reload."));
            return;
        }

        String rawAmount = args[1];
        String rawCurrency = args[2];
        if (!PaymosConstants.isSupportedInvoiceCurrency(rawCurrency)) {
            send(sender, errorMsg("Unsupported currency '" + PaymosRedactor.sanitizeForDisplay(rawCurrency)
                    + "'. Use one of 45 ISO 4217 fiats (USD, EUR, ...), 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT."));
            return;
        }
        String currency = rawCurrency.trim().toUpperCase(Locale.ROOT);
        final String validatedAmount;
        try {
            validatedAmount = PaymosConstants.validateInvoiceAmount(rawAmount, currency);
        } catch (IllegalArgumentException ex) {
            send(sender, errorMsg("Invalid amount for " + currency
                    + " (max " + PaymosConstants.getCurrencyDecimals(currency) + " decimal places, positive number required)."));
            return;
        }

        final String orderId;
        if (args.length >= 4) {
            try {
                orderId = PaymosConstants.validateSafeIdentifier(args[3], "Order ID");
            } catch (IllegalArgumentException ex) {
                send(sender, errorMsg("Order ID must be 1-128 safe characters (letters, digits, '-', '_', '.', ':')."));
                return;
            }
        } else {
            orderId = generateOrderId(sender);
        }

        String network = null;
        if (args.length == 5) {
            String candidateNet = args[4].trim().toUpperCase(Locale.ROOT);
            if (!PaymosConstants.isDepositNetwork(candidateNet)) {
                send(sender, errorMsg("Unsupported deposit network '" + PaymosRedactor.sanitizeForDisplay(candidateNet)
                        + "'. Supported: " + String.join(", ", PaymosConstants.DEPOSIT_NETWORKS) + "."));
                return;
            }
            network = candidateNet;
        }

        send(sender, infoMsg("Creating Paymos invoice for " + validatedAmount + " " + currency
                + " (order " + orderId + ")..."));

        PaymosClient.CreateInvoiceRequest req = new PaymosClient.CreateInvoiceRequest(
                projectId, validatedAmount, currency, orderId, network);

        clientOpt.get().createInvoiceAsync(req).whenComplete((invoice, throwable) -> {
            if (throwable != null) {
                send(sender, formatFailure("Invoice creation failed", throwable));
                return;
            }
            send(sender, formatInvoiceComponent("Invoice created", invoice));
        });
    }

    private void handleStatus(CommandSender sender, String[] args) {
        if (args.length != 2) {
            send(sender, errorMsg("Usage: /paymos status <invoice_id>"));
            return;
        }
        final String invoiceId;
        try {
            invoiceId = PaymosConstants.validateSafeIdentifier(args[1], "Invoice ID");
        } catch (IllegalArgumentException ex) {
            send(sender, errorMsg("Invoice ID must be 1-128 safe characters (not '.' or '..')."));
            return;
        }
        Optional<PaymosClient> clientOpt = runtime.paymentClient();
        if (clientOpt.isEmpty()) {
            send(sender, errorMsg("Payment credentials (pk_live_* or pk_test_*) are not configured."));
            return;
        }

        send(sender, infoMsg("Fetching status for invoice " + invoiceId + "..."));
        clientOpt.get().getInvoiceAsync(invoiceId).whenComplete((invoice, throwable) -> {
            if (throwable != null) {
                send(sender, formatFailure("Invoice lookup failed", throwable));
                return;
            }
            send(sender, formatInvoiceComponent("Invoice status", invoice));
        });
    }

    private void handleBalances(CommandSender sender) {
        if (!sender.hasPermission(PERM_BALANCE)) {
            send(sender, errorMsg("You do not have permission (" + PERM_BALANCE + ") to view balances."));
            return;
        }
        Optional<PaymosClient> payoutOpt = runtime.payoutClient();
        if (payoutOpt.isEmpty()) {
            send(sender, errorMsg("Payout credentials (rk_live_* or rk_test_*) are not configured. Set PAYMOS_PAYOUT_API_KEY and PAYMOS_PAYOUT_API_SECRET and run /paymos reload."));
            return;
        }

        send(sender, infoMsg("Fetching Paymos merchant balances..."));
        payoutOpt.get().getBalancesAsync().whenComplete((balances, throwable) -> {
            if (throwable != null) {
                send(sender, formatFailure("Balance lookup failed", throwable));
                return;
            }
            if (balances.isEmpty()) {
                send(sender, infoMsg("No asset balances reported yet."));
                return;
            }
            Component msg = prefix().append(Component.text("Available merchant balances:", NamedTextColor.GOLD));
            for (PaymosClient.BalanceEntry entry : balances) {
                msg = msg.append(Component.newline())
                        .append(Component.text(" - " + entry.currency() + ": ", NamedTextColor.GRAY))
                        .append(Component.text(entry.available(), NamedTextColor.GREEN));
            }
            send(sender, msg);
        });
    }

    private void handleReload(CommandSender sender) {
        if (!sender.hasPermission(PERM_ADMIN)) {
            send(sender, errorMsg("You do not have permission (" + PERM_ADMIN + ") to reload Paymos configuration."));
            return;
        }
        ReloadResult result = runtime.reloadConfigSafely();
        if (result.success()) {
            send(sender, prefix()
                    .append(Component.text("Configuration reloaded: ", NamedTextColor.GREEN))
                    .append(Component.text(result.safeSummary(), NamedTextColor.GRAY)));
        } else {
            send(sender, errorMsg("Configuration reload failed: " + result.safeSummary()));
        }
    }

    private void sendHelp(CommandSender sender) {
        Component help = prefix()
                .append(Component.text("PaymosPayments v" + PaymosConstants.PLUGIN_VERSION, NamedTextColor.GOLD))
                .append(Component.newline())
                .append(Component.text(" /paymos time", NamedTextColor.AQUA))
                .append(Component.text(" - Signed GET /v1/time & clock skew check", NamedTextColor.GRAY));
        if (sender.hasPermission(PERM_INVOICE)) {
            help = help.append(Component.newline())
                    .append(Component.text(" /paymos invoice <amount> <currency> [order_id] [network]", NamedTextColor.AQUA))
                    .append(Component.text(" - Create hosted checkout invoice", NamedTextColor.GRAY));
        }
        help = help.append(Component.newline())
                .append(Component.text(" /paymos status <invoice_id>", NamedTextColor.AQUA))
                .append(Component.text(" - Fetch invoice status", NamedTextColor.GRAY));
        if (sender.hasPermission(PERM_BALANCE)) {
            help = help.append(Component.newline())
                    .append(Component.text(" /paymos balances", NamedTextColor.AQUA))
                    .append(Component.text(" - Fetch merchant asset balances (Payout key)", NamedTextColor.GRAY));
        }
        if (sender.hasPermission(PERM_ADMIN)) {
            help = help.append(Component.newline())
                    .append(Component.text(" /paymos reload", NamedTextColor.AQUA))
                    .append(Component.text(" - Reload config.yml and environment variables", NamedTextColor.GRAY));
        }
        send(sender, help);
    }

    private static Component formatInvoiceComponent(String heading, PaymosClient.InvoiceResponse invoice) {
        NamedTextColor statusColor = statusColor(invoice.status());
        String envBadge = invoice.isTest() ? " [SANDBOX]" : " [LIVE]";
        Component msg = prefix()
                .append(Component.text(heading + envBadge + ": ", NamedTextColor.GOLD))
                .append(Component.text(PaymosRedactor.sanitizeForDisplay(invoice.invoiceId()), NamedTextColor.WHITE))
                .append(Component.newline())
                .append(Component.text(" Status: ", NamedTextColor.GRAY))
                .append(Component.text(PaymosRedactor.sanitizeForDisplay(invoice.rawStatus()), statusColor))
                .append(Component.text(invoice.isFinal() ? " (final)" : " (open)", NamedTextColor.DARK_GRAY));

        if (invoice.orderAmount() != null && invoice.orderCurrency() != null) {
            String safeAmount = PaymosRedactor.sanitizeForDisplay(invoice.orderAmount());
            String safeCurrency = PaymosRedactor.sanitizeForDisplay(invoice.orderCurrency());
            msg = msg.append(Component.newline())
                    .append(Component.text(" Order: ", NamedTextColor.GRAY))
                    .append(Component.text(safeAmount + " " + safeCurrency, NamedTextColor.WHITE));
            if (invoice.orderExternalId() != null && !invoice.orderExternalId().isBlank()) {
                msg = msg.append(Component.text(
                        " (order_id: " + PaymosRedactor.sanitizeForDisplay(invoice.orderExternalId()) + ")",
                        NamedTextColor.DARK_GRAY));
            }
        }
        if (invoice.payment() != null && invoice.payment().currency() != null && invoice.payment().network() != null) {
            PaymosClient.InvoicePaymentInfo pay = invoice.payment();
            String safeExpected = pay.expected() == null ? null : PaymosRedactor.sanitizeForDisplay(pay.expected());
            String safePayCurrency = PaymosRedactor.sanitizeForDisplay(pay.currency());
            String safePayNetwork = PaymosRedactor.sanitizeForDisplay(pay.network());
            msg = msg.append(Component.newline())
                    .append(Component.text(" Payment: ", NamedTextColor.GRAY))
                    .append(Component.text(
                            (safeExpected != null ? safeExpected + " " : "")
                                    + safePayCurrency + " on " + safePayNetwork,
                            NamedTextColor.AQUA));
        }
        URI checkout = invoice.checkoutUrl();
        if (checkout != null) {
            try {
                URI verified = PaymosConstants.validateCheckoutUrl(checkout.toString());
                String urlText = verified.toString();
                Component link = Component.text(urlText, NamedTextColor.AQUA, TextDecoration.UNDERLINED)
                        .clickEvent(ClickEvent.openUrl(urlText))
                        .hoverEvent(HoverEvent.showText(Component.text("Click to open Paymos Hosted Checkout")));
                msg = msg.append(Component.newline())
                        .append(Component.text(" Checkout: ", NamedTextColor.GRAY))
                        .append(link);
            } catch (IllegalArgumentException ignored) {
                // Defense-in-depth: never render ClickEvent.openUrl for unverified URLs.
            }
        }
        return msg;
    }

    private static NamedTextColor statusColor(PaymosConstants.InvoiceStatus status) {
        if (status == null) {
            return NamedTextColor.GRAY;
        }
        return switch (status) {
            case PAID, PAID_OVER -> NamedTextColor.GREEN;
            case AWAITING_CLIENT, AWAITING_PAYMENT, CONFIRMING, UNDERPAID_WAITING -> NamedTextColor.YELLOW;
            case UNDERPAID, EXPIRED, CANCELLED -> NamedTextColor.RED;
        };
    }

    private static Component formatFailure(String label, Throwable throwable) {
        Throwable root = throwable;
        while (root instanceof CompletionException && root.getCause() != null) {
            root = root.getCause();
        }
        if (root instanceof PaymosClient.PaymosClientException clientEx) {
            PaymosProblemDetails problem = clientEx.problemDetails();
            return errorMsg(label + ": " + problem.toSafeSummary());
        }
        return errorMsg(label + ": an unexpected error occurred.");
    }

    private static String generateOrderId(CommandSender sender) {
        String actor = sender instanceof Player p
                ? p.getName().replaceAll("[^A-Za-z0-9_-]", "")
                : "console";
        if (actor.isEmpty()) {
            actor = "srv";
        }
        if (actor.length() > 24) {
            actor = actor.substring(0, 24);
        }
        String suffix = UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        return "mc-" + actor.toLowerCase(Locale.ROOT) + "-" + suffix;
    }

    private static List<String> filterPrefix(List<String> options, String rawPrefix) {
        String prefix = rawPrefix == null ? "" : rawPrefix.toLowerCase(Locale.ROOT);
        List<String> matches = new ArrayList<>();
        for (String opt : options) {
            if (opt.toLowerCase(Locale.ROOT).startsWith(prefix)) {
                matches.add(opt);
            }
        }
        return matches;
    }

    private void send(CommandSender sender, Component component) {
        messageDispatcher.accept(sender, component);
    }

    private static Component prefix() {
        return Component.text("[Paymos] ", NamedTextColor.DARK_AQUA, TextDecoration.BOLD);
    }

    private static Component infoMsg(String text) {
        return prefix().append(Component.text(text, NamedTextColor.GRAY));
    }

    private static Component errorMsg(String text) {
        return prefix().append(Component.text(text, NamedTextColor.RED));
    }
}
