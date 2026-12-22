package io.floci.az.compat;

import com.azure.core.credential.AccessToken;
import com.azure.core.credential.TokenCredential;
import com.azure.core.credential.TokenRequestContext;
import com.azure.core.exception.HttpResponseException;
import com.azure.core.http.HttpPipelineCallContext;
import com.azure.core.http.HttpPipelineNextPolicy;
import com.azure.core.http.HttpPipelinePosition;
import com.azure.core.http.HttpResponse;
import com.azure.core.http.policy.HttpPipelinePolicy;
import com.azure.data.appconfiguration.ConfigurationClient;
import com.azure.data.appconfiguration.ConfigurationClientBuilder;
import com.azure.identity.ClientSecretCredentialBuilder;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The App Configuration SDK against an emulator started with {@code parity-overrides.strict-app-config-keys}: a store's
 * connection strings sign as Azure accepts them, a read-only one cannot write, and an Entra token for the audience
 * the SDK asks for is served. Every request the SDK sends is recorded, and printed, so a refusal shows what was signed.
 * Skipped when the emulator serves an unsigned request (the switch is off).
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@DisplayName("App Configuration: the SDK under strict-app-config-keys")
class AppConfigStrictCompatibilityTest {

    private static final String SUBSCRIPTION = "00000000-0000-0000-0000-000000000001";
    private static final String KV_API = "?api-version=2023-11-01";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    private final String store = "strictsdk" + UUID.randomUUID().toString().replace("-", "").substring(0, 10);
    private JsonNode keys;

    /** What the SDK sent: the method, the URL and the headers the signature and the token travel in. */
    private final List<String> sent = new CopyOnWriteArrayList<>();

    @BeforeAll
    void setup() throws Exception {
        EmulatorConfig.assumeEmulatorRunning();
        String arm = EmulatorConfig.httpBase() + "/subscriptions/" + SUBSCRIPTION + "/resourceGroups/strict-sdk-rg";
        String bearer = EntraTokens.bearer(EntraTokens.ARM_SCOPE);
        send(HttpRequest.newBuilder(URI.create(arm + "?api-version=2021-04-01")).header("Authorization", bearer)
                .header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString("{\"location\":\"eastus\"}")));
        String storeId = arm + "/providers/Microsoft.AppConfiguration/configurationStores/" + store
                + "?api-version=2024-06-01";
        send(HttpRequest.newBuilder(URI.create(storeId)).header("Authorization", bearer)
                .header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString("{\"location\":\"eastus\",\"sku\":{\"name\":\"standard\"}}")));
        keys = JSON.readTree(send(HttpRequest.newBuilder(URI.create(storeId.replace("?", "/listKeys?")))
                .header("Authorization", bearer).POST(HttpRequest.BodyPublishers.noBody()))).get("value");

        int unsigned = HTTP.send(HttpRequest.newBuilder(URI.create(dataPlane() + "/kv" + KV_API)).GET().build(),
                BodyHandlers.discarding()).statusCode();
        assumeTrue(unsigned == 401, "strict-app-config-keys is off: an unsigned request answered " + unsigned);
    }

    @BeforeEach
    void forgetSent() {
        sent.clear();
    }

    private static String send(HttpRequest.Builder request) throws Exception {
        java.net.http.HttpResponse<String> response = HTTP.send(request.build(), BodyHandlers.ofString());
        assertTrue(response.statusCode() < 300, response.statusCode() + " " + response.body());
        return response.body();
    }

    private String dataPlane() {
        return EmulatorConfig.httpBase() + "/" + store + "-appconfig";
    }

    /** The connection string {@code listKeys} answers for the key at {@code index}, its endpoint in https. */
    private String connectionString(int index) {
        return keys.get(index).get("connectionString").asText().replaceFirst("Endpoint=http://", "Endpoint=https://");
    }

    private ConfigurationClientBuilder recorded(ConfigurationClientBuilder builder) {
        return builder.addPolicy(new EmulatorConfig.ForceHttpPolicy()).addPolicy(new Recorder());
    }

    private ConfigurationClient withKey(int index) {
        return recorded(new ConfigurationClientBuilder().connectionString(connectionString(index))).buildClient();
    }

    @Test
    @DisplayName("a read-write connection string sets and gets a key-value")
    void aReadWriteConnectionStringSetsAndGets() {
        ConfigurationClient client = withKey(0);
        try {
            client.setConfigurationSetting("color", null, "blue");
            assertEquals("blue", client.getConfigurationSetting("color", null).getValue());
            assertEquals("blue", withKey(1).getConfigurationSetting("color", null).getValue());
        } finally {
            System.out.println("[appconfig-strict] read-write requests: " + sent);
        }
    }

    @Test
    @DisplayName("a read-only connection string reads, and its write is 403")
    void aReadOnlyConnectionStringReadsButCannotWrite() {
        withKey(0).setConfigurationSetting("shape", null, "round");
        ConfigurationClient readOnly = withKey(2);
        try {
            assertEquals("round", readOnly.getConfigurationSetting("shape", null).getValue());
            HttpResponseException refused = assertThrows(HttpResponseException.class,
                    () -> readOnly.setConfigurationSetting("shape", null, "square"));
            assertEquals(403, refused.getResponse().getStatusCode());
        } finally {
            System.out.println("[appconfig-strict] read-only requests: " + sent);
        }
    }

    @Test
    @DisplayName("a connection string with another secret is 401")
    void aConnectionStringWithAnotherSecretIsUnauthorized() {
        String forged = connectionString(0).replaceFirst("Secret=[^;]*", "Secret=" + "A".repeat(43) + "=");
        ConfigurationClient client = recorded(new ConfigurationClientBuilder().connectionString(forged)).buildClient();
        HttpResponseException refused = assertThrows(HttpResponseException.class,
                () -> client.getConfigurationSetting("color", null));
        assertEquals(401, refused.getResponse().getStatusCode());
        assertEquals("HMAC-SHA256 error=\"invalid_token\" error_description=\"Invalid Signature\", Bearer",
                refused.getResponse().getHeaderValue("WWW-Authenticate"));
    }

    @Test
    @DisplayName("an Entra token for the audience the SDK asks for is served")
    void anEntraTokenForTheSdksAudienceIsServed() {
        List<String> scopes = new CopyOnWriteArrayList<>();
        // A token from floci-az's token endpoint for exactly the scopes the SDK asks for: azure-identity's own request
        // is recorded apart (anEntraTokenRequestFromAzureIdentity) and is not what this test is about.
        TokenCredential recording = context -> {
            scopes.addAll(context.getScopes());
            return Mono.fromCallable(() -> tokenFor(String.join(" ", context.getScopes())));
        };
        String endpoint = EmulatorConfig.httpBase().replaceFirst("^http://", "https://") + "/" + store + "-appconfig";
        ConfigurationClient client = recorded(new ConfigurationClientBuilder().endpoint(endpoint)
                .credential(recording)).buildClient();
        try {
            client.setConfigurationSetting("entra", null, "yes");
            assertEquals("yes", client.getConfigurationSetting("entra", null).getValue());
        } finally {
            System.out.println("[appconfig-strict] Entra scopes: " + scopes + ", requests: " + sent);
        }
    }

    private static AccessToken tokenFor(String scope) throws Exception {
        String form = "grant_type=client_credentials&client_id=" + EntraTokens.CLIENT_ID + "&client_secret="
                + EntraTokens.CLIENT_SECRET + "&scope=" + java.net.URLEncoder.encode(scope, StandardCharsets.UTF_8);
        JsonNode token = JSON.readTree(send(HttpRequest.newBuilder(URI.create(EmulatorConfig.httpBase() + "/"
                        + EntraTokens.TENANT + "/oauth2/v2.0/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form))));
        return new AccessToken(token.get("access_token").asText(), OffsetDateTime.now().plusHours(1));
    }

    @Test
    @DisplayName("records the token request azure-identity's client secret credential sends for the SDK's scope")
    void anEntraTokenRequestFromAzureIdentity() {
        List<String> forms = new CopyOnWriteArrayList<>();
        TokenCredential credential = new ClientSecretCredentialBuilder().tenantId(EntraTokens.TENANT)
                .clientId(EntraTokens.CLIENT_ID).clientSecret(EntraTokens.CLIENT_SECRET)
                .authorityHost(EmulatorConfig.httpBase().replaceFirst("^http://", "https://"))
                .disableInstanceDiscovery()
                .addPolicy(new EmulatorConfig.ForceHttpPolicy())
                .addPolicy((context, next) -> {
                    com.azure.core.util.BinaryData body = context.getHttpRequest().getBodyAsBinaryData();
                    if (body != null) {
                        forms.add(body.toString().replaceFirst("client_secret=[^&]*", "client_secret=<secret>"));
                    }
                    return next.process();
                })
                .build();
        AccessToken token = credential.getToken(new TokenRequestContext()
                .addScopes("https://appconfig.azure.com/.default")).block(Duration.ofSeconds(30));
        System.out.println("[appconfig-strict] azure-identity token requests: " + forms + ", aud: "
                + audience(token == null ? null : token.getToken()));
        assertTrue(token != null);
    }

    private static String audience(String jwt) {
        if (jwt == null || jwt.split("\\.").length < 2) {
            return null;
        }
        try {
            return JSON.readTree(java.util.Base64.getUrlDecoder().decode(jwt.split("\\.")[1])).path("aud").asText();
        } catch (Exception e) {
            return "unreadable";
        }
    }

    /** Records each request as the SDK sends it, after it was signed or given its token. */
    private final class Recorder implements HttpPipelinePolicy {
        @Override
        public Mono<HttpResponse> process(HttpPipelineCallContext context, HttpPipelineNextPolicy next) {
            com.azure.core.http.HttpRequest request = context.getHttpRequest();
            String authorization = request.getHeaders().getValue("Authorization");
            sent.add(request.getHttpMethod() + " " + request.getUrl() + " Host=" + request.getHeaders().getValue("Host")
                    + " Date=" + request.getHeaders().getValue("Date")
                    + " x-ms-date=" + request.getHeaders().getValue("x-ms-date")
                    + " Authorization=" + (authorization == null ? null
                    : authorization.startsWith("Bearer ") ? "Bearer <token>" : authorization.replaceFirst(
                            "Signature=.*", "Signature=<signature>")));
            return next.process();
        }

        @Override
        public HttpPipelinePosition getPipelinePosition() {
            return HttpPipelinePosition.PER_RETRY;
        }
    }
}
