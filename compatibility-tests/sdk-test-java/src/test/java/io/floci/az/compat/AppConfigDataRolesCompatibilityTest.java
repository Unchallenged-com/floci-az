package io.floci.az.compat;

import com.azure.core.credential.AccessToken;
import com.azure.core.credential.TokenCredential;
import com.azure.core.exception.HttpResponseException;
import com.azure.data.appconfiguration.ConfigurationClient;
import com.azure.data.appconfiguration.ConfigurationClientBuilder;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.util.Base64;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The App Configuration SDK, with an Entra credential, against an emulator started with
 * {@code parity-overrides.strict-data-roles}: the caller reads with App Configuration Data Reader, writes with
 * App Configuration Data Owner, and gets {@code 403} without the role. Skipped when the emulator serves a token
 * whose principal holds no role (the switch is off).
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@DisplayName("App Configuration: the SDK under strict-data-roles")
class AppConfigDataRolesCompatibilityTest {

    private static final String SUBSCRIPTION = "00000000-0000-0000-0000-000000000001";
    private static final String DATA_READER = "516239f1-63e1-4d78-a4de-a74fb236a071";
    private static final String DATA_OWNER = "5ae67dd6-50cb-40e7-96ff-dc2bfa4b606b";
    /** The scope the App Configuration SDK asks a token for on an endpoint that is not an Azure host. */
    private static final String SDK_SCOPE = "https://appconfig.azure.com/.default";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    private final String group = EmulatorConfig.httpBase() + "/subscriptions/" + SUBSCRIPTION
            + "/resourceGroups/roles-sdk-rg";
    private String armBearer;
    private String principal;

    @BeforeAll
    void setup() throws Exception {
        EmulatorConfig.assumeEmulatorRunning();
        armBearer = EntraTokens.bearer(EntraTokens.ARM_SCOPE);
        send(HttpRequest.newBuilder(URI.create(group + "?api-version=2021-04-01")).header("Authorization", armBearer)
                .header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString("{\"location\":\"eastus\"}")));
        String token = token(SDK_SCOPE);
        principal = JSON.readTree(Base64.getUrlDecoder().decode(token.split("\\.")[1])).get("oid").asText();

        String probe = createStore();
        int status = HTTP.send(HttpRequest.newBuilder(URI.create(dataPlane(probe) + "/kv?api-version=2023-11-01"))
                .header("Authorization", "Bearer " + token).GET().build(), BodyHandlers.discarding()).statusCode();
        assumeTrue(status == 403, "strict-data-roles is off: a token with no role answered " + status);
    }

    /** A client-credentials token of the dev app for {@code scope} alone. */
    private static String token(String scope) throws Exception {
        return JSON.readTree(send(HttpRequest.newBuilder(URI.create(EmulatorConfig.httpBase() + "/"
                        + EntraTokens.TENANT + "/oauth2/v2.0/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("grant_type=client_credentials&client_id="
                        + EntraTokens.CLIENT_ID + "&client_secret=" + EntraTokens.CLIENT_SECRET + "&scope="
                        + URLEncoder.encode(scope, StandardCharsets.UTF_8))))).get("access_token").asText();
    }

    /**
     * The SDK's credential: a token for the first scope the SDK asks for, requested alone. The emulator takes a
     * client-credentials token's audience from the first scope sent, and through MSAL these requests got tokens for
     * {@code openid}.
     */
    private static TokenCredential credential() {
        return context -> Mono.fromCallable(() -> new AccessToken(token(context.getScopes().get(0)),
                OffsetDateTime.now().plusMinutes(30)));
    }

    private static String send(HttpRequest.Builder request) throws Exception {
        HttpResponse<String> response = HTTP.send(request.build(), BodyHandlers.ofString(StandardCharsets.UTF_8));
        assertTrue(response.statusCode() < 300, response.statusCode() + " " + response.body());
        return response.body();
    }

    private String storeId(String store) {
        return group + "/providers/Microsoft.AppConfiguration/configurationStores/" + store;
    }

    /** A new store; answers its name. */
    private String createStore() throws Exception {
        String store = "rolesdk" + UUID.randomUUID().toString().replace("-", "").substring(0, 10);
        send(HttpRequest.newBuilder(URI.create(storeId(store) + "?api-version=2024-06-01"))
                .header("Authorization", armBearer).header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString("{\"location\":\"eastus\",\"sku\":{\"name\":\"standard\"}}")));
        return store;
    }

    private void assign(String store, String role) throws Exception {
        String scope = storeId(store).substring(EmulatorConfig.httpBase().length());
        String body = "{\"properties\":{\"roleDefinitionId\":\"/subscriptions/" + SUBSCRIPTION
                + "/providers/Microsoft.Authorization/roleDefinitions/" + role + "\",\"principalId\":\"" + principal
                + "\"}}";
        send(HttpRequest.newBuilder(URI.create(EmulatorConfig.httpBase() + scope
                        + "/providers/Microsoft.Authorization/roleAssignments/" + UUID.randomUUID()
                        + "?api-version=2022-04-01"))
                .header("Authorization", armBearer).header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString(body)));
    }

    private static String dataPlane(String store) {
        return EmulatorConfig.httpBase() + "/" + store + "-appconfig";
    }

    private static ConfigurationClient client(String store) {
        String endpoint = dataPlane(store).replaceFirst("^http://", "https://");
        return new ConfigurationClientBuilder().endpoint(endpoint).credential(credential())
                .addPolicy(new EmulatorConfig.ForceHttpPolicy()).buildClient();
    }

    private static int refusal(Runnable call) {
        return assertThrows(HttpResponseException.class, call::run).getResponse().getStatusCode();
    }

    @Test
    @DisplayName("without a data role, a read and a write are 403")
    void withoutADataRoleReadAndWriteAreForbidden() throws Exception {
        ConfigurationClient client = client(createStore());
        assertEquals(403, refusal(() -> client.getConfigurationSetting("color", null)));
        assertEquals(403, refusal(() -> client.setConfigurationSetting("color", null, "blue")));
    }

    @Test
    @DisplayName("App Configuration Data Reader reads, and its write is 403")
    void theDataReaderReadsButCannotWrite() throws Exception {
        String store = createStore();
        assign(store, DATA_READER);
        ConfigurationClient client = client(store);
        assertEquals(0, client.listConfigurationSettings(null).stream().count());
        assertEquals(403, refusal(() -> client.setConfigurationSetting("color", null, "blue")));
    }

    @Test
    @DisplayName("App Configuration Data Owner writes, reads and deletes")
    void theDataOwnerWritesReadsAndDeletes() throws Exception {
        String store = createStore();
        assign(store, DATA_OWNER);
        ConfigurationClient client = client(store);
        client.setConfigurationSetting("color", null, "blue");
        assertEquals("blue", client.getConfigurationSetting("color", null).getValue());
        client.deleteConfigurationSetting("color", null);
    }
}
