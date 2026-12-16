package io.floci.az.compat;

import com.azure.cosmos.CosmosClient;
import com.azure.cosmos.CosmosClientBuilder;
import com.azure.cosmos.CosmosContainer;
import com.azure.cosmos.CosmosException;
import com.azure.cosmos.models.PartitionKey;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestMethodOrder;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The Cosmos DB SDK, with the official client-secret credential and the scope it asks for by default
 * ({@code https://host/.default}, without the port), against an emulator started with
 * {@code parity-overrides.strict-cosmos-keys} and {@code strict-data-roles}: without a data-plane role the client
 * cannot even read the account, a custom role grants its own data actions, Cosmos DB Built-in Data Reader reads and
 * cannot write, Data Contributor writes, no role
 * lets an Entra token create a database, and an account with {@code disableLocalAuth} refuses its key. The Java SDK
 * always reaches account {@code devstoreaccount1}, so that is the ARM account the roles are assigned on. Skipped when
 * the emulator serves a token whose principal holds no role (the switches are off).
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
@DisplayName("Cosmos DB: the SDK under strict-cosmos-keys and strict-data-roles")
class CosmosDataRolesCompatibilityTest {

    private static final String SUBSCRIPTION = "00000000-0000-0000-0000-000000000001";
    private static final String API = "?api-version=2024-05-15";
    private static final String DATA_READER = "00000000-0000-0000-0000-000000000001";
    private static final String DATA_CONTRIBUTOR = "00000000-0000-0000-0000-000000000002";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    private final String account = EmulatorConfig.httpBase() + "/subscriptions/" + SUBSCRIPTION
            + "/resourceGroups/cosmos-roles-sdk-rg/providers/Microsoft.DocumentDB/databaseAccounts/"
            + EmulatorConfig.ACCOUNT;
    private final String httpsBase = EmulatorConfig.httpBase().replace("http://", "https://");
    private final String database = "rolesdb" + UUID.randomUUID().toString().replace("-", "").substring(0, 8);
    private String armBearer;
    private String principal;
    private CosmosClient keyClient;

    @BeforeAll
    void setup() throws Exception {
        EmulatorConfig.assumeEmulatorRunning();
        EmulatorConfig.installEmulatorTlsCert();
        armBearer = EntraTokens.bearer(EntraTokens.ARM_SCOPE);
        String group = account.substring(0, account.indexOf("/providers/"));
        arm("PUT", group + "?api-version=2021-04-01", "{\"location\":\"eastus\"}");
        arm("PUT", account + API, "{\"location\":\"eastus\",\"properties\":{\"databaseAccountOfferType\":\"Standard\","
                + "\"locations\":[{\"locationName\":\"East US\",\"failoverPriority\":0}]}}");
        // Databases and containers are made through the management plane: an Entra token cannot make them.
        arm("PUT", account + "/sqlDatabases/" + database + API,
                "{\"properties\":{\"resource\":{\"id\":\"" + database + "\"}}}");
        arm("PUT", account + "/sqlDatabases/" + database + "/containers/orders" + API,
                "{\"properties\":{\"resource\":{\"id\":\"orders\",\"partitionKey\":{\"paths\":[\"/pk\"],"
                        + "\"kind\":\"Hash\"}}}}");
        keyClient = EmulatorConfig.buildCosmosClient();
        keyClient.getDatabase(database).getContainer("orders").createItem(Map.of("id", "one", "pk", "a"));

        String token = token("https://cosmos.azure.com/.default");
        principal = JSON.readTree(Base64.getUrlDecoder().decode(token.split("\\.")[1])).get("oid").asText();
        int status = HTTP.send(HttpRequest.newBuilder(URI.create(EmulatorConfig.httpBase() + "/"
                        + EmulatorConfig.ACCOUNT + "-cosmos/dbs"))
                .header("Authorization", URLEncoder.encode("type=aad&ver=1.0&sig=" + token, StandardCharsets.UTF_8))
                .GET().build(), BodyHandlers.discarding()).statusCode();
        assumeTrue(status == 403, "strict-data-roles is off: a token with no role answered " + status);
    }

    @AfterAll
    void teardown() throws Exception {
        if (keyClient != null) {
            keyClient.close();
        }
        if (armBearer != null) {
            HTTP.send(HttpRequest.newBuilder(URI.create(account + API)).header("Authorization", armBearer)
                    .DELETE().build(), BodyHandlers.discarding());
        }
    }

    /** A client-credentials token of the dev app for {@code scope} alone. */
    private static String token(String scope) throws Exception {
        HttpResponse<String> response = HTTP.send(HttpRequest.newBuilder(URI.create(EmulatorConfig.httpBase() + "/"
                        + EntraTokens.TENANT + "/oauth2/v2.0/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("grant_type=client_credentials&client_id="
                        + EntraTokens.CLIENT_ID + "&client_secret=" + EntraTokens.CLIENT_SECRET + "&scope="
                        + URLEncoder.encode(scope, StandardCharsets.UTF_8))).build(),
                BodyHandlers.ofString(StandardCharsets.UTF_8));
        return JSON.readTree(response.body()).get("access_token").asText();
    }

    private void arm(String method, String url, String body) throws Exception {
        HttpResponse<String> response = HTTP.send(HttpRequest.newBuilder(URI.create(url))
                .header("Authorization", armBearer).header("Content-Type", "application/json")
                .method(method, HttpRequest.BodyPublishers.ofString(body)).build(),
                BodyHandlers.ofString(StandardCharsets.UTF_8));
        assertTrue(response.statusCode() < 300, method + " " + url + ": " + response.statusCode() + " "
                + response.body());
    }

    private void assign(String role, String scope) throws Exception {
        arm("PUT", account + "/sqlRoleAssignments/" + UUID.randomUUID() + API,
                "{\"properties\":{\"roleDefinitionId\":\"" + account.substring(EmulatorConfig.httpBase().length())
                        + "/sqlRoleDefinitions/" + role + "\",\"scope\":\"" + scope + "\",\"principalId\":\""
                        + principal + "\"}}");
    }

    private CosmosClient entraClient() {
        return new CosmosClientBuilder().endpoint(httpsBase).credential(EntraTokens.credential()).gatewayMode()
                .endpointDiscoveryEnabled(false).buildClient();
    }

    @Test
    @Order(1)
    @DisplayName("without a data-plane role the client cannot read the account")
    void withoutARoleTheAccountCannotBeRead() {
        // The SDK reads the account while it builds the client, and wraps that failure.
        RuntimeException failed = assertThrows(RuntimeException.class, () -> entraClient().close());
        Throwable cause = failed;
        while (cause != null && !(cause instanceof CosmosException)) {
            cause = cause.getCause();
        }
        assertTrue(cause instanceof CosmosException, String.valueOf(failed));
        CosmosException refused = (CosmosException) cause;
        assertEquals(403, refused.getStatusCode());
        assertEquals(5301, refused.getSubStatusCode());
        assertTrue(refused.getMessage().contains("Request for Read DatabaseAccount is blocked"), refused.getMessage());
    }

    @Test
    @Order(2)
    @DisplayName("a custom role definition grants its data actions: an item is read, none is created")
    void aCustomDefinitionGrantsItsDataActions() throws Exception {
        String definition = account + "/sqlRoleDefinitions/" + UUID.randomUUID();
        arm("PUT", definition + API, "{\"properties\":{\"roleName\":\"item-reader\",\"type\":\"CustomRole\","
                + "\"assignableScopes\":[\"" + account.substring(EmulatorConfig.httpBase().length()) + "\"],"
                + "\"permissions\":[{\"dataActions\":[\"Microsoft.DocumentDB/databaseAccounts/readMetadata\","
                + "\"Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/read\"]}]}}");
        assign(definition.substring(definition.lastIndexOf('/') + 1), "/");
        try (CosmosClient client = entraClient()) {
            CosmosContainer orders = client.getDatabase(database).getContainer("orders");
            assertEquals("one", orders.readItem("one", new PartitionKey("a"), Map.class).getItem().get("id"));
            CosmosException refused = assertThrows(CosmosException.class,
                    () -> orders.createItem(Map.of("id", "two", "pk", "a")));
            assertEquals(403, refused.getStatusCode());
            assertEquals(5302, refused.getSubStatusCode());
        }
    }

    @Test
    @Order(3)
    @DisplayName("Data Reader reads an item and cannot create one")
    void theDataReaderReadsAndCannotWrite() throws Exception {
        assign(DATA_READER, "/");
        try (CosmosClient client = entraClient()) {
            CosmosContainer orders = client.getDatabase(database).getContainer("orders");
            assertEquals("one", orders.readItem("one", new PartitionKey("a"), Map.class).getItem().get("id"));
            CosmosException refused = assertThrows(CosmosException.class,
                    () -> orders.createItem(Map.of("id", "two", "pk", "a")));
            assertEquals(403, refused.getStatusCode());
            assertEquals(5302, refused.getSubStatusCode());
        }
    }

    @Test
    @Order(4)
    @DisplayName("Data Contributor on the container creates an item and still cannot create a database")
    void theDataContributorWritesItemsButNoDatabase() throws Exception {
        assign(DATA_CONTRIBUTOR, "/dbs/" + database + "/colls/orders");
        try (CosmosClient client = entraClient()) {
            client.getDatabase(database).getContainer("orders").createItem(Map.of("id", "three", "pk", "a"));
            CosmosException refused = assertThrows(CosmosException.class,
                    () -> client.createDatabase(database + "x"));
            assertEquals(403, refused.getStatusCode());
            assertEquals(5300, refused.getSubStatusCode());
        }
    }

    @Test
    @Order(5)
    @DisplayName("disableLocalAuth refuses the account key, the Entra client still reads")
    void disableLocalAuthRefusesTheKey() throws Exception {
        arm("PATCH", account + API, "{\"properties\":{\"disableLocalAuth\":true}}");
        try {
            CosmosException refused = assertThrows(CosmosException.class, () -> keyClient.getDatabase(database)
                    .getContainer("orders").readItem("one", new PartitionKey("a"), Map.class));
            assertEquals(401, refused.getStatusCode());
            assertEquals(5202, refused.getSubStatusCode());
            try (CosmosClient client = entraClient()) {
                client.getDatabase(database).getContainer("orders").readItem("one", new PartitionKey("a"), Map.class);
            }
        } finally {
            arm("PATCH", account + API, "{\"properties\":{\"disableLocalAuth\":false}}");
        }
    }
}
