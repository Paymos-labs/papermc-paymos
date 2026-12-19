package io.paymos.papermc.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import io.paymos.papermc.PaymosPlugin;
import io.paymos.papermc.command.PaymosCommand;
import io.paymos.papermc.core.PaymosClient;
import io.paymos.papermc.core.PaymosConstants;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.TextComponent;
import net.kyori.adventure.text.event.ClickEvent;
import org.bukkit.command.CommandSender;
import org.bukkit.configuration.file.YamlConfiguration;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Tests {@link PaymosConfig} YAML + environment override precedence and {@link PaymosCommand}
 * permissions, input validation, async non-blocking execution, Adventure link rendering, and tab completion.
 */
class PaymosConfigAndCommandTest {

    private static final String TEST_SECRET = "sk_" + "test_" + "cfgSecret1234";
    private static final String TEST_WH_SECRET = "whsec_" + "test_" + "rotationSecret99";

    private HttpServer server;
    private String baseUrl;

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void bundledPluginYmlAndConfigYmlMatchPaperMcContract() throws Exception {
        try (InputStream pluginStream = getClass().getResourceAsStream("/plugin.yml");
             InputStream configStream = getClass().getResourceAsStream("/config.yml")) {
            assertNotNull(pluginStream, "plugin.yml must exist on classpath");
            assertNotNull(configStream, "config.yml must exist on classpath");

            YamlConfiguration pluginYml = YamlConfiguration.loadConfiguration(
                    new InputStreamReader(pluginStream, StandardCharsets.UTF_8));
            assertEquals("PaymosPayments", pluginYml.getString("name"));
            assertEquals("1.0.0", pluginYml.getString("version"));
            assertEquals("io.paymos.papermc.PaymosPlugin", pluginYml.getString("main"));
            assertEquals("1.21", pluginYml.getString("api-version"));
            assertEquals("https://paymos.io/docs/overview", pluginYml.getString("website"));
            assertEquals(List.of("Paymos Labs"), pluginYml.getStringList("authors"));
            assertEquals("op", pluginYml.getString("permissions.paymos.use.default"));
            assertEquals("op", pluginYml.getString("permissions.paymos.invoice.default"));
            assertEquals("op", pluginYml.getString("permissions.paymos.balance.default"));
            assertEquals("op", pluginYml.getString("permissions.paymos.admin.default"));

            YamlConfiguration defaultConfig = YamlConfiguration.loadConfiguration(
                    new InputStreamReader(configStream, StandardCharsets.UTF_8));
            PaymosConfig loaded = PaymosConfig.load(defaultConfig, k -> null);
            assertEquals("https://api.paymos.io", loaded.baseUrl());
            assertEquals(15, loaded.timeoutSeconds());
            assertFalse(loaded.hasPaymentCredentials());
            assertFalse(loaded.hasPayoutCredentials());
            assertFalse(loaded.hasWebhookSecret());
        }
    }

    @Test
    void configEnvVarsOverrideYamlAndSummaryNeverLeaksSecrets() {
        YamlConfiguration yaml = new YamlConfiguration();
        yaml.set("base-url", "https://api.paymos.io");
        yaml.set("timeout-seconds", 15);
        yaml.set("project-id", "prj_from_yaml");
        yaml.set("api-key", "pk_test_yamlKey12345");
        yaml.set("api-secret", "yaml_secret_should_be_overridden");
        yaml.set("webhook-secret", "whsec_yaml_old");

        Map<String, String> env = Map.of(
                PaymosConfig.ENV_TIMEOUT_SECONDS, "25",
                PaymosConfig.ENV_PROJECT_ID, "prj_from_env",
                PaymosConfig.ENV_API_KEY, "pk_live_envKey987654",
                PaymosConfig.ENV_API_SECRET, TEST_SECRET,
                PaymosConfig.ENV_WEBHOOK_SECRET, TEST_WH_SECRET,
                PaymosConfig.ENV_PREVIOUS_WEBHOOK_SECRET, "whsec_prev_rotation_55"
        );

        PaymosConfig cfg = PaymosConfig.load(yaml, env::get);
        assertEquals("https://api.paymos.io", cfg.baseUrl());
        assertEquals(25, cfg.timeoutSeconds());
        assertEquals("prj_from_env", cfg.projectId());
        assertEquals("pk_live_envKey987654", cfg.apiKey());
        assertEquals(TEST_SECRET, cfg.apiSecret());
        assertEquals(2, cfg.webhookSecrets().size());
        assertTrue(cfg.envOverridesUsed());

        String summary = cfg.toSafeSummary();
        String str = cfg.toString();
        assertFalse(summary.contains(TEST_SECRET));
        assertFalse(summary.contains(TEST_WH_SECRET));
        assertFalse(summary.contains("whsec_prev_rotation_55"));
        assertFalse(str.contains(TEST_SECRET));
        assertTrue(summary.contains("pk_live_...7654"));
        assertTrue(summary.contains("env overrides active"));
    }

    @Test
    void configRejectsPlaintextBaseUrlAndInvalidTimeout() {
        YamlConfiguration badUrl = new YamlConfiguration();
        badUrl.set("base-url", "http://api.paymos.io");
        assertThrows(IllegalArgumentException.class, () -> PaymosConfig.load(badUrl, k -> null));

        YamlConfiguration badTimeout = new YamlConfiguration();
        badTimeout.set("base-url", "https://api.paymos.io");
        badTimeout.set("timeout-seconds", 999);
        assertThrows(IllegalArgumentException.class, () -> PaymosConfig.load(badTimeout, k -> null));
    }

    @Test
    void commandEnforcesGranularPermissionsAndInputValidation() throws Exception {
        List<Component> messages = new CopyOnWriteArrayList<>();
        PaymosCommand.RuntimeBridge emptyRuntime = new PaymosCommand.RuntimeBridge() {
            @Override
            public Optional<PaymosClient> paymentClient() {
                return Optional.empty();
            }

            @Override
            public Optional<PaymosClient> payoutClient() {
                return Optional.empty();
            }

            @Override
            public Optional<PaymosClient> anySignedClient() {
                return Optional.empty();
            }

            @Override
            public String defaultProjectId() {
                return "prj_1";
            }

            @Override
            public PaymosCommand.ReloadResult reloadConfigSafely() {
                return new PaymosCommand.ReloadResult(true, "baseUrl=https://api.paymos.io, timeout=15s");
            }
        };

        PaymosCommand cmd = new PaymosCommand(emptyRuntime, (s, c) -> messages.add(c));

        // No permission at all
        CommandSender noPerm = fakeSender("Guest", Set.of());
        cmd.onCommand(noPerm, null, "paymos", new String[]{"time"});
        assertTrue(flatten(messages.get(messages.size() - 1)).contains(PaymosCommand.PERM_USE));

        // Has paymos.use only -> denied invoice, balances, reload
        CommandSender basic = fakeSender("BasicOp", Set.of(PaymosCommand.PERM_USE));
        cmd.onCommand(basic, null, "paymos", new String[]{"invoice", "10.00", "USD"});
        assertTrue(flatten(messages.get(messages.size() - 1)).contains(PaymosCommand.PERM_INVOICE));

        cmd.onCommand(basic, null, "paymos", new String[]{"balances"});
        assertTrue(flatten(messages.get(messages.size() - 1)).contains(PaymosCommand.PERM_BALANCE));

        cmd.onCommand(basic, null, "paymos", new String[]{"reload"});
        assertTrue(flatten(messages.get(messages.size() - 1)).contains(PaymosCommand.PERM_ADMIN));

        // M-1: reloadConfigSafely and onDisable must be synchronized to prevent reload/disable races
        Method reloadMethod = PaymosPlugin.class.getDeclaredMethod("reloadConfigSafely");
        Method disableMethod = PaymosPlugin.class.getDeclaredMethod("onDisable");
        assertTrue(Modifier.isSynchronized(reloadMethod.getModifiers()));
        assertTrue(Modifier.isSynchronized(disableMethod.getModifiers()));

        // L-3: empty/null args in onTabComplete must return empty list without throwing
        assertTrue(cmd.onTabComplete(basic, null, "paymos", null).isEmpty());
        assertTrue(cmd.onTabComplete(basic, null, "paymos", new String[0]).isEmpty());

        // L-3: /paymos help filters subcommands based on sender permissions
        cmd.onCommand(basic, null, "paymos", new String[]{"help"});
        String basicHelp = flatten(messages.get(messages.size() - 1));
        assertTrue(basicHelp.contains("/paymos time"));
        assertTrue(basicHelp.contains("/paymos status"));
        assertFalse(basicHelp.contains("/paymos invoice"));
        assertFalse(basicHelp.contains("/paymos balances"));
        assertFalse(basicHelp.contains("/paymos reload"));

        // H-1: dot segments rejected by command validation before network call
        cmd.onCommand(basic, null, "paymos", new String[]{"status", ".."});
        assertTrue(flatten(messages.get(messages.size() - 1)).contains("Invoice ID"));

        // Tab completion respects permissions
        List<String> basicTabs = cmd.onTabComplete(basic, null, "paymos", new String[]{""});
        assertTrue(basicTabs.contains("time"));
        assertTrue(basicTabs.contains("status"));
        assertFalse(basicTabs.contains("invoice"));
        assertFalse(basicTabs.contains("balances"));
        assertFalse(basicTabs.contains("reload"));

        CommandSender admin = fakeSender("AdminOp", Set.of(
                PaymosCommand.PERM_USE, PaymosCommand.PERM_INVOICE, PaymosCommand.PERM_BALANCE, PaymosCommand.PERM_ADMIN));
        cmd.onCommand(admin, null, "paymos", new String[]{"help"});
        String adminHelp = flatten(messages.get(messages.size() - 1));
        assertTrue(adminHelp.contains("/paymos invoice"));
        assertTrue(adminHelp.contains("/paymos balances"));
        assertTrue(adminHelp.contains("/paymos reload"));

        List<String> adminTabs = cmd.onTabComplete(admin, null, "paymos", new String[]{""});
        assertTrue(adminTabs.containsAll(List.of("time", "invoice", "status", "balances", "reload")));
        List<String> currencyTabs = cmd.onTabComplete(admin, null, "paymos", new String[]{"invoice", "10.00", "XA"});
        assertEquals(List.of("XAUT"), currencyTabs);
    }

    @Test
    void asyncCommandsDeliverValidatedCheckoutLinkTimeSkewAndBalances() throws Exception {
        server.createContext("/v1/time", exchange ->
                respond(exchange, 200, "{\"server_time\":1700000095}"));
        server.createContext("/v1/invoices", exchange -> {
            if ("POST".equals(exchange.getRequestMethod())) {
                respond(exchange, 201, """
                        {
                          "invoice_id": "inv_cmd_1",
                          "project_id": "prj_1",
                          "status": "awaiting_client",
                          "is_final": false,
                          "is_test": true,
                          "payment_url": "https://checkout.paymos.io/invoice/inv_cmd_1",
                          "order": {
                            "external_id": "mc-order-42",
                            "amount": "25.00",
                            "currency": "USD"
                          }
                        }
                        """);
            } else {
                respond(exchange, 200, """
                        {
                          "invoice_id": "inv_cmd_1",
                          "project_id": "prj_1",
                          "status": "paid",
                          "is_final": true,
                          "is_test": true,
                          "payment_url": "https://pay.paymos.io/i/inv_cmd_1",
                          "order": {
                            "external_id": "mc-order-42",
                            "amount": "25.00",
                            "currency": "USD"
                          }
                        }
                        """);
            }
        });
        server.createContext("/v1/balances", exchange ->
                respond(exchange, 200, "[{\"currency\":\"USDT\",\"available\":\"99.00\"}]"));

        Clock fixed = Clock.fixed(Instant.ofEpochSecond(1700000000L), ZoneOffset.UTC);
        try (PaymosClient payClient = new PaymosClient("pk_test_cmd123", TEST_SECRET, baseUrl, true,
                     null, fixed, 0, Duration.ofMillis(10), Duration.ofSeconds(5), PaymosClient.DEFAULT_MAX_RESPONSE_BYTES);
             PaymosClient payoutClient = new PaymosClient("rk_test_cmd123", TEST_SECRET, baseUrl, true,
                     null, fixed, 0, Duration.ofMillis(10), Duration.ofSeconds(5), PaymosClient.DEFAULT_MAX_RESPONSE_BYTES)) {

            PaymosCommand.RuntimeBridge runtime = new PaymosCommand.RuntimeBridge() {
                @Override
                public Optional<PaymosClient> paymentClient() {
                    return Optional.of(payClient);
                }

                @Override
                public Optional<PaymosClient> payoutClient() {
                    return Optional.of(payoutClient);
                }

                @Override
                public Optional<PaymosClient> anySignedClient() {
                    return Optional.of(payClient);
                }

                @Override
                public String defaultProjectId() {
                    return "prj_1";
                }

                @Override
                public PaymosCommand.ReloadResult reloadConfigSafely() {
                    return new PaymosCommand.ReloadResult(true, "baseUrl=https://api.paymos.io, timeout=15s");
                }
            };

            CommandSender op = fakeSender("ServerOp", Set.of(
                    PaymosCommand.PERM_USE, PaymosCommand.PERM_INVOICE, PaymosCommand.PERM_BALANCE, PaymosCommand.PERM_ADMIN));

            // 1. /paymos time (95s skew -> warning emitted asynchronously)
            List<Component> timeMsgs = new CopyOnWriteArrayList<>();
            CountDownLatch timeLatch = new CountDownLatch(2);
            PaymosCommand timeCmd = new PaymosCommand(runtime, (s, c) -> {
                timeMsgs.add(c);
                timeLatch.countDown();
            });
            timeCmd.onCommand(op, null, "paymos", new String[]{"time"});
            assertTrue(timeLatch.await(5, TimeUnit.SECONDS));
            String timeResult = flatten(timeMsgs.get(1));
            assertTrue(timeResult.contains("1700000095"));
            assertTrue(timeResult.contains("+95s"));
            assertTrue(timeResult.contains("Warning: clock skew"));

            // 2. /paymos invoice 25.00 USD mc-order-42 (clickable validated URL)
            List<Component> invMsgs = new CopyOnWriteArrayList<>();
            CountDownLatch invLatch = new CountDownLatch(2);
            PaymosCommand invCmd = new PaymosCommand(runtime, (s, c) -> {
                invMsgs.add(c);
                invLatch.countDown();
            });
            invCmd.onCommand(op, null, "paymos", new String[]{"invoice", "25.00", "USD", "mc-order-42"});
            assertTrue(invLatch.await(5, TimeUnit.SECONDS));
            Component invComponent = invMsgs.get(1);
            assertTrue(flatten(invComponent).contains("inv_cmd_1"));
            ClickEvent click = findFirstClickEvent(invComponent);
            assertNotNull(click, "Checkout URL must have a ClickEvent.openUrl");
            assertEquals("https://checkout.paymos.io/invoice/inv_cmd_1", click.value());

            // 3. /paymos invoice invalid decimal & dot-segment order_id rejected synchronously before network call
            List<Component> badInvMsgs = new CopyOnWriteArrayList<>();
            PaymosCommand badInvCmd = new PaymosCommand(runtime, (s, c) -> badInvMsgs.add(c));
            badInvCmd.onCommand(op, null, "paymos", new String[]{"invoice", "10.5", "JPY"});
            assertEquals(1, badInvMsgs.size());
            assertTrue(flatten(badInvMsgs.get(0)).contains("max 0 decimal places"));

            badInvCmd.onCommand(op, null, "paymos", new String[]{"invoice", "10.00", "USD", ".."});
            assertEquals(2, badInvMsgs.size());
            assertTrue(flatten(badInvMsgs.get(1)).contains("Order ID"));

            badInvCmd.onCommand(op, null, "paymos", new String[]{"status", ".."});
            assertEquals(3, badInvMsgs.size());
            assertTrue(flatten(badInvMsgs.get(2)).contains("Invoice ID"));

            // 4. /paymos status inv_cmd_1
            List<Component> statusMsgs = new CopyOnWriteArrayList<>();
            CountDownLatch statusLatch = new CountDownLatch(2);
            PaymosCommand statusCmd = new PaymosCommand(runtime, (s, c) -> {
                statusMsgs.add(c);
                statusLatch.countDown();
            });
            statusCmd.onCommand(op, null, "paymos", new String[]{"status", "inv_cmd_1"});
            assertTrue(statusLatch.await(5, TimeUnit.SECONDS));
            assertTrue(flatten(statusMsgs.get(1)).contains(PaymosConstants.InvoiceStatus.PAID.wireValue()));

            // 5. /paymos balances
            List<Component> balMsgs = new CopyOnWriteArrayList<>();
            CountDownLatch balLatch = new CountDownLatch(2);
            PaymosCommand balCmd = new PaymosCommand(runtime, (s, c) -> {
                balMsgs.add(c);
                balLatch.countDown();
            });
            balCmd.onCommand(op, null, "paymos", new String[]{"balances"});
            assertTrue(balLatch.await(5, TimeUnit.SECONDS));
            String balText = flatten(balMsgs.get(1));
            assertTrue(balText.contains("USDT"));
            assertTrue(balText.contains("99.00"));

            // 6. /paymos reload (zero secrets)
            List<Component> reloadMsgs = new CopyOnWriteArrayList<>();
            PaymosCommand reloadCmd = new PaymosCommand(runtime, (s, c) -> reloadMsgs.add(c));
            reloadCmd.onCommand(op, null, "paymos", new String[]{"reload"});
            String reloadText = flatten(reloadMsgs.get(0));
            assertTrue(reloadText.contains("Configuration reloaded"));
            assertFalse(reloadText.contains(TEST_SECRET));
        }
    }

    private static CommandSender fakeSender(String name, Set<String> permissions) {
        return (CommandSender) Proxy.newProxyInstance(
                CommandSender.class.getClassLoader(),
                new Class<?>[]{CommandSender.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getName" -> name;
                    case "hasPermission" -> args != null && args.length == 1
                            && args[0] instanceof String p && permissions.contains(p);
                    case "isOp" -> false;
                    case "sendMessage" -> null;
                    case "toString" -> "FakeSender(" + name + ")";
                    case "hashCode" -> System.identityHashCode(proxy);
                    case "equals" -> proxy == (args != null && args.length == 1 ? args[0] : null);
                    default -> throw new UnsupportedOperationException("Unexpected method: " + method.getName());
                }
        );
    }

    private static String flatten(Component component) {
        StringBuilder sb = new StringBuilder();
        appendText(component, sb);
        return sb.toString();
    }

    private static void appendText(Component component, StringBuilder out) {
        if (component instanceof TextComponent tc) {
            out.append(tc.content());
        }
        for (Component child : component.children()) {
            appendText(child, out);
        }
    }

    private static ClickEvent findFirstClickEvent(Component component) {
        if (component.clickEvent() != null) {
            return component.clickEvent();
        }
        for (Component child : component.children()) {
            ClickEvent found = findFirstClickEvent(child);
            if (found != null) {
                return found;
            }
        }
        return null;
    }

    private static void respond(com.sun.net.httpserver.HttpExchange exchange, int status, String body)
            throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}
