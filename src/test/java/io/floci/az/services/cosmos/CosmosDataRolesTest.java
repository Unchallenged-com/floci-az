package io.floci.az.services.cosmos;

import io.floci.az.services.entra.EntraStore;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.path.json.JsonPath;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code parity-overrides.strict-data-roles} on the Cosmos DB NoSQL data plane: a request with an Entra token is served
 * only when its principal, or a group it belongs to, holds a Cosmos DB data-plane role ({@code sqlRoleAssignments}) at
 * the account, the database or the container whose data actions cover it. The roles are Learn's two built-in ones,
 * Cosmos DB Built-in Data Reader and Data Contributor, distinct from Azure RBAC roles.
 */
@QuarkusTest
@TestProfile(CosmosDataRolesTest.Profile.class)
@DisplayName("Cosmos DB: parity-overrides.strict-data-roles checks the caller's data-plane role")
class CosmosDataRolesTest {

    public static class Profile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("floci-az.parity-overrides.strict-cosmos-keys", "true",
                    "floci-az.parity-overrides.strict-data-roles", "true");
        }
    }

    private static final String SUB = "23100000-0000-4000-8000-000000000002";
    private static final String TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String API = "?api-version=2024-05-15";
    private static final String DATA_READER = "00000000-0000-0000-0000-000000000001";
    private static final String DATA_CONTRIBUTOR = "00000000-0000-0000-0000-000000000002";
    private static final String PREFIX = "Microsoft.DocumentDB/databaseAccounts/";

    private String token;
    private String principal;

    @BeforeEach
    void reset() {
        given().post("/_floci/state/reset").then().statusCode(200);
        token = given().formParam("grant_type", "client_credentials")
                .formParam("client_id", EntraStore.DEV_CLIENT_ID)
                .formParam("client_secret", EntraStore.DEV_CLIENT_SECRET)
                .formParam("scope", "https://cosmos.azure.com/.default")
                .when().post("/" + TENANT + "/oauth2/v2.0/token")
                .then().statusCode(200).extract().path("access_token");
        String payload = new String(Base64.getUrlDecoder().decode(token.split("\\.")[1]), StandardCharsets.UTF_8);
        principal = JsonPath.from(payload).getString("oid");
    }

    private static String account(String name) {
        return "/subscriptions/" + SUB + "/resourceGroups/rg/providers/Microsoft.DocumentDB/databaseAccounts/" + name;
    }

    /** An account with database {@code shop}, containers {@code orders} and {@code returns}, and item {@code one}. */
    private static void createAccount(String name) {
        given().contentType("application/json")
                .body("{\"location\": \"eastus\", \"properties\": {\"databaseAccountOfferType\": \"Standard\","
                        + " \"locations\": [{\"locationName\": \"East US\", \"failoverPriority\": 0}]}}")
                .put(account(name) + API).then().statusCode(200);
        String key = given().post(account(name) + "/listKeys" + API).then().statusCode(200)
                .extract().path("primaryMasterKey");
        String base = "/" + name + "-cosmos";
        master(key, "POST", "dbs", "").contentType("application/json").body("{\"id\":\"shop\"}")
                .post(base + "/dbs").then().statusCode(201);
        for (String container : new String[] {"orders", "returns"}) {
            master(key, "POST", "colls", "dbs/shop").contentType("application/json")
                    .body("{\"id\":\"" + container + "\",\"partitionKey\":{\"paths\":[\"/pk\"],\"kind\":\"Hash\"}}")
                    .post(base + "/dbs/shop/colls").then().statusCode(201);
        }
        master(key, "POST", "docs", "dbs/shop/colls/orders").header("x-ms-documentdb-partitionkey", "[\"a\"]")
                .contentType("application/json").body("{\"id\":\"one\",\"pk\":\"a\"}")
                .post(base + "/dbs/shop/colls/orders/docs").then().statusCode(201);
    }

    private static RequestSpecification master(String key, String verb, String type, String link) {
        String date = DateTimeFormatter.RFC_1123_DATE_TIME.format(ZonedDateTime.now(ZoneOffset.UTC));
        return given().header("x-ms-date", date)
                .header("Authorization", CosmosStrictKeysTest.masterToken(key, verb, type, link, date));
    }

    private RequestSpecification entra() {
        return given().header("Authorization",
                URLEncoder.encode("type=aad&ver=1.0&sig=" + token, StandardCharsets.UTF_8));
    }

    /** Assigns the built-in {@code role} to {@code principalId} at {@code scope}; answers the assignment's ARM id. */
    private static String assign(String accountName, String role, String scope, String principalId) {
        String id = account(accountName) + "/sqlRoleAssignments/" + UUID.randomUUID();
        given().contentType("application/json")
                .body("{\"properties\": {\"roleDefinitionId\": \"" + account(accountName) + "/sqlRoleDefinitions/"
                        + role + "\", \"scope\": \"" + scope + "\", \"principalId\": \"" + principalId + "\"}}")
                .put(id + API).then().statusCode(202);
        return id;
    }

    private String blocked(String accountName, String action, String resource) {
        return "Request blocked by Auth " + accountName + " : Request is blocked because principal [" + principal
                + "] does not have required RBAC permissions to perform action [" + PREFIX + action + "] on resource ["
                + resource + "]. Learn more: https://aka.ms/cosmos-native-rbac.";
    }

    private RequestSpecification item() {
        return entra().header("x-ms-documentdb-partitionkey", "[\"a\"]").contentType("application/json");
    }

    @Test
    void everyAccountHasTheTwoBuiltInDataRoles() {
        createAccount("defs");
        given().get(account("defs") + "/sqlRoleDefinitions" + API).then().statusCode(200)
                .body("value", hasSize(2))
                .body("value.properties.roleName",
                        containsInAnyOrder("Cosmos DB Built-in Data Reader", "Cosmos DB Built-in Data Contributor"));
        given().get(account("defs") + "/sqlRoleDefinitions/" + DATA_READER + API).then().statusCode(200)
                .body("id", equalTo(account("defs") + "/sqlRoleDefinitions/" + DATA_READER))
                .body("name", equalTo(DATA_READER))
                .body("type", equalTo("Microsoft.DocumentDB/databaseAccounts/sqlRoleDefinitions"))
                .body("properties.type", equalTo("BuiltInRole"))
                .body("properties.permissions[0].dataActions", containsInAnyOrder(
                        PREFIX + "readMetadata",
                        PREFIX + "sqlDatabases/containers/items/read",
                        PREFIX + "sqlDatabases/containers/executeQuery",
                        PREFIX + "sqlDatabases/containers/readChangeFeed"));
        given().get(account("defs") + "/sqlRoleDefinitions/" + DATA_CONTRIBUTOR + API).then().statusCode(200)
                .body("properties.permissions[0].dataActions", containsInAnyOrder(
                        PREFIX + "readMetadata",
                        PREFIX + "sqlDatabases/containers/*",
                        PREFIX + "sqlDatabases/containers/items/*"));
        // A missing one answers as a 2025 recording does: no ARM error envelope, the definition's id in brackets.
        String missing = UUID.randomUUID().toString();
        String message = given().get(account("defs") + "/sqlRoleDefinitions/" + missing + API).then().statusCode(404)
                .body("code", equalTo("NotFound")).body("error", nullValue())
                .extract().path("message");
        assertTrue(message.matches("Unable to find a SQL Role Definition with ID \\[" + missing + "\\]\\.\r\n"
                + "ActivityId: [0-9a-f-]{36}, Microsoft\\.Azure\\.Documents\\.Common/2\\.14\\.0"), message);
    }

    /** Creates custom definition {@code name} on the account with {@code dataActions}; answers its ARM id. */
    private static String define(String accountName, String name, String... dataActions) {
        String id = account(accountName) + "/sqlRoleDefinitions/" + name;
        given().contentType("application/json")
                .body("{\"properties\": {\"roleName\": \"" + name + "\", \"type\": \"CustomRole\","
                        + " \"assignableScopes\": [\"" + account(accountName) + "/\"],"
                        + " \"permissions\": [{\"dataActions\": [\"" + String.join("\", \"", dataActions) + "\"]}]}}")
                .put(id + API).then().statusCode(202);
        return id;
    }

    @Test
    void aCustomDefinitionIsCreatedReadListedAndDeleted() {
        // The shapes of SqlResources_CreateUpdateSqlRoleDefinition, and of the definition a 2025 recording reads back:
        // the account's id without the trailing slash it was sent with, and notDataActions empty when not sent.
        createAccount("custom");
        String id = define("custom", "reader-of-items", PREFIX + "sqlDatabases/containers/items/read");

        given().get(id + API).then().statusCode(200)
                .body("id", equalTo(id))
                .body("name", equalTo("reader-of-items"))
                .body("type", equalTo("Microsoft.DocumentDB/databaseAccounts/sqlRoleDefinitions"))
                .body("properties.roleName", equalTo("reader-of-items"))
                .body("properties.type", equalTo("CustomRole"))
                .body("properties.assignableScopes", contains(account("custom")))
                .body("properties.permissions[0].dataActions", contains(PREFIX + "sqlDatabases/containers/items/read"))
                .body("properties.permissions[0].notDataActions", hasSize(0));
        given().get(account("custom") + "/sqlRoleDefinitions" + API).then().statusCode(200)
                .body("value.name", containsInAnyOrder(DATA_READER, DATA_CONTRIBUTOR, "reader-of-items"));

        given().delete(id + API).then().statusCode(202);
        given().get(id + API).then().statusCode(404);
        given().delete(id + API).then().statusCode(204);
        given().get(account("custom") + "/sqlRoleDefinitions" + API).then().statusCode(200).body("value", hasSize(2));
    }

    @Test
    void aCustomDefinitionGrantsItsDataActionsAndNoOthers() {
        createAccount("customroles");
        String id = define("customroles", "item-reader", PREFIX + "readMetadata",
                PREFIX + "sqlDatabases/containers/items/read");
        String assignment = account("customroles") + "/sqlRoleAssignments/" + UUID.randomUUID();
        given().contentType("application/json")
                .body("{\"properties\": {\"roleDefinitionId\": \"" + id + "\", \"scope\": \"/\","
                        + " \"principalId\": \"" + principal + "\"}}")
                .put(assignment + API).then().statusCode(202);

        item().get("/customroles-cosmos/dbs/shop/colls/orders/docs/one").then().statusCode(200);
        item().body("{\"id\":\"two\",\"pk\":\"a\"}").post("/customroles-cosmos/dbs/shop/colls/orders/docs")
                .then().statusCode(403).header("x-ms-substatus", "5302")
                .body("message", equalTo(blocked("customroles", "sqlDatabases/containers/items/create",
                        "/dbs/shop/colls/orders")));
    }

    @Test
    void definitionAndAssignmentWritesAreLongRunningOperationsThatHaveSucceeded() {
        // A 2025 recording: every write answers 202 {"status": "Enqueued"} with Azure-AsyncOperation under the
        // account's location, read Succeeded; a DELETE's operation result reads Succeeded too, and the REST spec gives
        // a PUT's operation result as the resource. Deleting what is not there is 204.
        createAccount("lro");
        String definition = account("lro") + "/sqlRoleDefinitions/" + UUID.randomUUID();
        Response put = given().contentType("application/json")
                .body("{\"properties\": {\"roleName\": \"r\", \"type\": \"CustomRole\", \"assignableScopes\": [\""
                        + account("lro") + "\"], \"permissions\": [{\"dataActions\": [\"" + PREFIX
                        + "readMetadata\"]}]}}")
                .put(definition + API).then().statusCode(202).body("status", equalTo("Enqueued"))
                .extract().response();
        String status = CosmosArmServiceTest.pathOf(put.header("Azure-AsyncOperation"));
        assertTrue(status.startsWith("/subscriptions/" + SUB
                + "/providers/Microsoft.DocumentDB/locations/eastus/operationsStatus/"), status);
        given().get(status).then().statusCode(200).body("status", equalTo("Succeeded"));
        String result = CosmosArmServiceTest.pathOf(put.header("Location"));
        assertTrue(result.startsWith(definition + "/operationResults/"), result);
        given().get(result).then().statusCode(200).body("id", equalTo(definition))
                .body("properties.roleName", equalTo("r"));

        String assignment = account("lro") + "/sqlRoleAssignments/" + UUID.randomUUID();
        Response assigned = given().contentType("application/json")
                .body("{\"properties\": {\"roleDefinitionId\": \"" + definition + "\", \"scope\": \"/\","
                        + " \"principalId\": \"" + principal + "\"}}")
                .put(assignment + API).then().statusCode(202).body("status", equalTo("Enqueued")).extract().response();
        given().get(CosmosArmServiceTest.pathOf(assigned.header("Azure-AsyncOperation"))).then().statusCode(200)
                .body("status", equalTo("Succeeded"));
        given().get(assignment + API).then().statusCode(200).body("properties.principalId", equalTo(principal));

        for (String id : new String[] {assignment, definition}) {
            Response deleted = given().delete(id + API).then().statusCode(202)
                    .body("status", equalTo("Enqueued")).extract().response();
            given().get(CosmosArmServiceTest.pathOf(deleted.header("Azure-AsyncOperation"))).then().statusCode(200)
                    .body("status", equalTo("Succeeded"));
            given().get(CosmosArmServiceTest.pathOf(deleted.header("Location"))).then().statusCode(200)
                    .body("status", equalTo("Succeeded"));
            given().delete(id + API).then().statusCode(204);
        }
    }

    @Test
    void anAssignmentIsCreatedReadListedAndDeleted() {
        createAccount("crud");
        String id = assign("crud", DATA_READER, "/", principal);
        given().get(id + API).then().statusCode(200)
                .body("id", equalTo(id))
                .body("type", equalTo("Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments"))
                .body("properties.roleDefinitionId", equalTo(account("crud") + "/sqlRoleDefinitions/" + DATA_READER))
                .body("properties.scope", equalTo("/"))
                .body("properties.principalId", equalTo(principal));
        given().get(account("crud") + "/sqlRoleAssignments" + API).then().statusCode(200)
                .body("value.id", containsInAnyOrder(id));

        given().delete(id + API).then().statusCode(202);
        given().delete(id + API).then().statusCode(204);
        String name = id.substring(id.lastIndexOf('/') + 1);
        String message = given().get(id + API).then().statusCode(404)
                .body("code", equalTo("NotFound")).body("error", nullValue())
                .extract().path("message");
        assertTrue(message.matches("Unable to find a SQL Role Assignment with ID \\[" + name + "\\]\\.\r\n"
                + "ActivityId: [0-9a-f-]{36}, Microsoft\\.Azure\\.Documents\\.Common/2\\.14\\.0"), message);
    }

    @Test
    void aTokenWhosePrincipalHoldsNoRoleIsForbidden() {
        createAccount("none");
        entra().get("/none-cosmos/").then().statusCode(403)
                .header("x-ms-substatus", "5301")
                .body("code", equalTo("Forbidden"))
                .body("message", equalTo("Request blocked by Auth none : Request for Read DatabaseAccount is blocked"
                        + " because principal [" + principal + "] does not have required RBAC permissions to perform"
                        + " action [" + PREFIX + "readMetadata] on any scope. Learn more:"
                        + " https://aka.ms/cosmos-native-rbac."));
        entra().get("/none-cosmos/dbs").then().statusCode(403)
                .header("x-ms-substatus", "5301")
                .body("message", equalTo(blocked("none", "readMetadata", "/")));
        item().get("/none-cosmos/dbs/shop/colls/orders/docs/one").then().statusCode(403)
                .header("x-ms-substatus", "5302")
                .body("message", equalTo(blocked("none", "sqlDatabases/containers/items/read",
                        "/dbs/shop/colls/orders")));
    }

    @Test
    void theDataReaderReadsAndQueriesButCannotWrite() {
        createAccount("reader");
        assign("reader", DATA_READER, "/", principal);

        entra().get("/reader-cosmos/").then().statusCode(200);
        entra().get("/reader-cosmos/dbs").then().statusCode(200);
        entra().get("/reader-cosmos/dbs/shop/colls/orders").then().statusCode(200);
        item().get("/reader-cosmos/dbs/shop/colls/orders/docs/one").then().statusCode(200);
        entra().header("x-ms-documentdb-isquery", "True").header("x-ms-documentdb-query-enablecrosspartition", "True")
                .contentType("application/query+json").body("{\"query\":\"SELECT * FROM c\"}")
                .post("/reader-cosmos/dbs/shop/colls/orders/docs").then().statusCode(200);

        item().body("{\"id\":\"two\",\"pk\":\"a\"}").post("/reader-cosmos/dbs/shop/colls/orders/docs")
                .then().statusCode(403).header("x-ms-substatus", "5302")
                .body("message", equalTo(blocked("reader", "sqlDatabases/containers/items/create",
                        "/dbs/shop/colls/orders")));
        item().header("x-ms-documentdb-is-upsert", "True").body("{\"id\":\"one\",\"pk\":\"a\"}")
                .post("/reader-cosmos/dbs/shop/colls/orders/docs").then().statusCode(403)
                .body("message", equalTo(blocked("reader", "sqlDatabases/containers/items/upsert",
                        "/dbs/shop/colls/orders")));
        item().body("{\"id\":\"one\",\"pk\":\"a\"}").put("/reader-cosmos/dbs/shop/colls/orders/docs/one")
                .then().statusCode(403)
                .body("message", equalTo(blocked("reader", "sqlDatabases/containers/items/replace",
                        "/dbs/shop/colls/orders")));
        item().delete("/reader-cosmos/dbs/shop/colls/orders/docs/one").then().statusCode(403)
                .body("message", equalTo(blocked("reader", "sqlDatabases/containers/items/delete",
                        "/dbs/shop/colls/orders")));
        item().get("/reader-cosmos/dbs/shop/colls/orders/docs/one").then().statusCode(200);
    }

    @Test
    void theDataContributorOnAContainerWritesThereAndNowhereElse() {
        createAccount("contrib");
        assign("contrib", DATA_CONTRIBUTOR, account("contrib") + "/dbs/shop/colls/orders", principal);

        entra().get("/contrib-cosmos/").then().statusCode(200);
        item().body("{\"id\":\"two\",\"pk\":\"a\"}").post("/contrib-cosmos/dbs/shop/colls/orders/docs")
                .then().statusCode(201);
        item().body("{\"id\":\"two\",\"pk\":\"a\",\"n\":1}").put("/contrib-cosmos/dbs/shop/colls/orders/docs/two")
                .then().statusCode(200);
        item().delete("/contrib-cosmos/dbs/shop/colls/orders/docs/two").then().statusCode(204);

        item().body("{\"id\":\"r\",\"pk\":\"a\"}").post("/contrib-cosmos/dbs/shop/colls/returns/docs")
                .then().statusCode(403)
                .body("message", equalTo(blocked("contrib", "sqlDatabases/containers/items/create",
                        "/dbs/shop/colls/returns")));
        entra().get("/contrib-cosmos/dbs").then().statusCode(403)
                .body("message", equalTo(blocked("contrib", "readMetadata", "/")));
    }

    @Test
    void aRoleOnTheDatabaseCoversItsContainers() {
        createAccount("dbscope");
        assign("dbscope", DATA_READER, "/dbs/shop", principal);
        item().get("/dbscope-cosmos/dbs/shop/colls/orders/docs/one").then().statusCode(200);
        entra().get("/dbscope-cosmos/dbs/shop/colls").then().statusCode(200);
        entra().get("/dbscope-cosmos/dbs").then().statusCode(403);
    }

    @Test
    void removingTheAssignmentCutsThePrincipalOff() {
        createAccount("revoke");
        String id = assign("revoke", DATA_CONTRIBUTOR, "/", principal);
        item().get("/revoke-cosmos/dbs/shop/colls/orders/docs/one").then().statusCode(200);

        given().delete(id + API).then().statusCode(202);

        item().get("/revoke-cosmos/dbs/shop/colls/orders/docs/one").then().statusCode(403);
    }

    @Test
    void aRoleOnAnotherAccountGrantsNothingHere() {
        createAccount("here");
        createAccount("there");
        assign("there", DATA_CONTRIBUTOR, "/", principal);
        item().get("/there-cosmos/dbs/shop/colls/orders/docs/one").then().statusCode(200);
        item().get("/here-cosmos/dbs/shop/colls/orders/docs/one").then().statusCode(403);
    }

    @Test
    void aRoleOfAGroupThePrincipalBelongsToCounts() {
        createAccount("grouped");
        String group = given().contentType("application/json")
                .body("{\"displayName\":\"readers\",\"mailEnabled\":false,\"mailNickname\":\"readers\","
                        + "\"securityEnabled\":true}")
                .post("/v1.0/groups").then().statusCode(201).extract().path("id");
        given().contentType("application/json")
                .body("{\"@odata.id\": \"https://graph.microsoft.com/v1.0/directoryObjects/" + principal + "\"}")
                .post("/v1.0/groups/" + group + "/members/$ref").then().statusCode(204);
        assign("grouped", DATA_READER, "/", group);

        item().get("/grouped-cosmos/dbs/shop/colls/orders/docs/one").then().statusCode(200);
    }

    @Test
    void anAzureRbacRoleAssignmentIsNotACosmosDataRole() {
        createAccount("azrbac");
        given().contentType("application/json")
                .body("{\"properties\":{\"roleDefinitionId\":\"/subscriptions/" + SUB
                        + "/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635\","
                        + "\"principalId\":\"" + principal + "\"}}")
                .put(account("azrbac") + "/providers/Microsoft.Authorization/roleAssignments/" + UUID.randomUUID()
                        + "?api-version=2022-04-01").then().statusCode(201);
        item().get("/azrbac-cosmos/dbs/shop/colls/orders/docs/one").then().statusCode(403);
    }

    @Test
    void anAccountKeyIsNotChecked() {
        createAccount("keyed");
        String key = given().post(account("keyed") + "/listKeys" + API).then().statusCode(200)
                .extract().path("primaryReadonlyMasterKey");
        master(key, "GET", "docs", "dbs/shop/colls/orders/docs/one").header("x-ms-documentdb-partitionkey", "[\"a\"]")
                .get("/keyed-cosmos/dbs/shop/colls/orders/docs/one").then().statusCode(200);
    }
}
