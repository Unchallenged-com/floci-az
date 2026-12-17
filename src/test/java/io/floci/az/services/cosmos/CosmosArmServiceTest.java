package io.floci.az.services.cosmos;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import io.restassured.response.ValidatableResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Base64;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.endsWith;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasKey;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.startsWith;

/**
 * The {@code Microsoft.DocumentDB} management plane at the api-version azurerm pins (2024-05-15). The bodies are the
 * shapes azurerm sends; the answers pin what azurerm reads back, and that a database or container made through
 * either plane is the one the other plane serves.
 */
@QuarkusTest
@DisplayName("Microsoft.DocumentDB: database accounts, SQL databases and containers")
class CosmosArmServiceTest {

    private static final String SUB = "17900000-0000-4000-8000-000000000001";
    private static final String OTHER_SUB = "17900000-0000-4000-8000-000000000002";
    private static final String API = "?api-version=2024-05-15";
    private static final String ACCOUNT_BODY = "{\"location\": \"eastus\", \"kind\": \"GlobalDocumentDB\","
            + " \"tags\": {\"env\": \"test\"}, \"properties\": {\"databaseAccountOfferType\": \"Standard\","
            + " \"consistencyPolicy\": {\"defaultConsistencyLevel\": \"Session\", \"maxIntervalInSeconds\": 5,"
            + " \"maxStalenessPrefix\": 100},"
            + " \"locations\": [{\"locationName\": \"East US\", \"failoverPriority\": 0, \"isZoneRedundant\": false}]}}";
    private static final String CONTAINER_BODY = "{\"properties\": {\"resource\": {\"id\": \"orders\","
            + " \"partitionKey\": {\"paths\": [\"/customerId\"], \"kind\": \"Hash\"}}, \"options\": {}}}";

    @BeforeEach
    void reset() {
        given().post("/_floci/state/reset").then().statusCode(200);
    }

    private static String accounts(String sub, String rg) {
        return "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.DocumentDB/databaseAccounts";
    }

    private static String account(String name) {
        return accounts(SUB, "rg") + "/" + name;
    }

    private static String database(String account, String database) {
        return account(account) + "/sqlDatabases/" + database;
    }

    private static String container(String account, String database, String container) {
        return database(account, database) + "/containers/" + container;
    }

    private static Response put(String path, String body) {
        return given().contentType("application/json").body(body).when().put(path + API);
    }

    private static void createAccount(String name) {
        put(account(name), ACCOUNT_BODY).then().statusCode(200);
    }

    private static void createDatabase(String account, String name) {
        put(database(account, name), "{\"properties\": {\"resource\": {\"id\": \"" + name + "\"}, \"options\": {}}}")
                .then().statusCode(202);
    }

    /** A long-running write's {@code 202 {"status": "Enqueued"}}, and what its result URL answers: the resource. */
    private static ValidatableResponse written(Response accepted) {
        accepted.then().statusCode(202).body("status", equalTo("Enqueued"));
        return given().get(pathOf(accepted.header("Location"))).then().statusCode(200);
    }

    // ── Accounts ─────────────────────────────────────────────────────────────

    @Test
    void creatingAnAccountAnswersItProvisionedWithItsDataPlaneEndpoint() {
        put(account("cosmos-alpha"), ACCOUNT_BODY).then().statusCode(200)
                .body("id", equalTo(account("cosmos-alpha")))
                .body("name", equalTo("cosmos-alpha"))
                .body("type", equalTo("Microsoft.DocumentDB/databaseAccounts"))
                .body("location", equalTo("eastus"))
                .body("kind", equalTo("GlobalDocumentDB"))
                .body("tags.env", equalTo("test"))
                .body("properties.provisioningState", equalTo("Creating"))
                .body("properties.documentEndpoint", endsWith("/cosmos-alpha-cosmos/"))
                .body("properties.databaseAccountOfferType", equalTo("Standard"))
                .body("properties.consistencyPolicy.defaultConsistencyLevel", equalTo("Session"))
                .body("properties.disableKeyBasedMetadataWriteAccess", equalTo(false))
                .body("properties.backupPolicy.type", equalTo("Periodic"))
                .body("properties.writeLocations", hasSize(1))
                .body("properties.writeLocations[0].locationName", equalTo("eastus"))
                .body("properties.writeLocations[0].documentEndpoint", endsWith("/cosmos-alpha-cosmos/"))
                .body("properties.failoverPolicies[0].id", equalTo("cosmos-alpha-eastus"))
                .body("properties.failoverPolicies[0].failoverPriority", equalTo(0));

        given().get(account("cosmos-alpha") + API).then().statusCode(200)
                .body("properties.provisioningState", equalTo("Succeeded"));
        put(account("cosmos-alpha"), ACCOUNT_BODY).then().statusCode(200)
                .body("properties.provisioningState", equalTo("Updating"));
    }

    /** azurerm 4.x sends {@code "backupPolicy": null} for an account without a {@code backup} block. */
    @Test
    void aPropertySentAsNullAnswersWithItsDefault() {
        put(account("cosmos-nullbackup"), """
                {"location": "eastus", "kind": "GlobalDocumentDB",
                 "properties": {"databaseAccountOfferType": "Standard", "backupPolicy": null,
                   "locations": [{"locationName": "eastus", "failoverPriority": 0}]}}
                """).then().statusCode(200)
                .body("properties.backupPolicy.type", equalTo("Periodic"));

        given().get(account("cosmos-nullbackup") + API).then().statusCode(200)
                .body("properties.backupPolicy.type", equalTo("Periodic"))
                .body("properties.backupPolicy.periodicModeProperties.backupIntervalInMinutes", equalTo(240));
    }

    @Test
    void accountsAreListedByResourceGroupAndBySubscription() {
        createAccount("cosmos-one");
        put(accounts(SUB, "rg-two") + "/cosmos-two", ACCOUNT_BODY).then().statusCode(200);

        given().get(accounts(SUB, "rg") + API).then().statusCode(200)
                .body("value.name", containsInAnyOrder("cosmos-one"));
        given().get("/subscriptions/" + SUB + "/providers/Microsoft.DocumentDB/databaseAccounts" + API).then()
                .statusCode(200)
                .body("value.name", containsInAnyOrder("cosmos-one", "cosmos-two"));
    }

    @Test
    void patchingAnAccountMergesTagsAndProperties() {
        createAccount("cosmos-patch");

        given().contentType("application/json")
                .body("{\"tags\": {\"env\": \"prod\"}, \"properties\": {\"publicNetworkAccess\": \"Disabled\"}}")
                .when().patch(account("cosmos-patch") + API).then().statusCode(200)
                .body("tags.env", equalTo("prod"))
                .body("properties.publicNetworkAccess", equalTo("Disabled"))
                .body("properties.consistencyPolicy.defaultConsistencyLevel", equalTo("Session"));
    }

    @Test
    void anAccountNameIsTakenInEverySubscription() {
        createAccount("cosmos-global");

        put(accounts(OTHER_SUB, "rg") + "/cosmos-global", ACCOUNT_BODY).then().statusCode(409)
                .body("error.code", equalTo("Conflict"));
        given().head("/providers/Microsoft.DocumentDB/databaseAccountNames/cosmos-global" + API).then()
                .statusCode(200);
        given().head("/providers/Microsoft.DocumentDB/databaseAccountNames/cosmos-free" + API).then()
                .statusCode(404);
    }

    @Test
    void movingAnAccountToAnotherLocationIsRefused() {
        createAccount("cosmos-moving");

        put(account("cosmos-moving"), ACCOUNT_BODY.replace("\"location\": \"eastus\"", "\"location\": \"westus\""))
                .then().statusCode(400)
                .body("error.code", equalTo("InvalidResourceLocation"));
    }

    @Test
    void anAccountHasFourDistinctKeysThePrimaryOneTheEmulatorKey() {
        createAccount("cosmos-keys");

        Map<String, String> keys = given().post(account("cosmos-keys") + "/listKeys" + API).then().statusCode(200)
                .body("primaryMasterKey", equalTo(CosmosArmService.EMULATOR_KEY))
                .extract().jsonPath().getMap("$", String.class, String.class);
        assertEquals(4, Set.copyOf(keys.values()).size(), "four distinct keys: " + keys);
        for (String key : keys.values()) {
            assertEquals(64, Base64.getDecoder().decode(key).length);
        }
        given().get(account("cosmos-keys") + "/readonlykeys" + API).then().statusCode(200)
                .body("primaryReadonlyMasterKey", equalTo(keys.get("primaryReadonlyMasterKey")))
                .body("secondaryReadonlyMasterKey", equalTo(keys.get("secondaryReadonlyMasterKey")))
                .body("$", not(hasKey("primaryMasterKey")));
        given().post(account("cosmos-keys") + "/listConnectionStrings" + API).then().statusCode(200)
                .body("connectionStrings", hasSize(4))
                .body("connectionStrings.description", hasItem("Primary SQL Connection String"))
                .body("connectionStrings[0].connectionString", endsWith(
                        "/cosmos-keys-cosmos/;AccountKey=" + keys.get("primaryMasterKey") + ";"))
                .body("connectionStrings[1].connectionString", endsWith(
                        ";AccountKey=" + keys.get("secondaryMasterKey") + ";"))
                .body("connectionStrings[2].connectionString", endsWith(
                        ";AccountKey=" + keys.get("primaryReadonlyMasterKey") + ";"))
                .body("connectionStrings[3].connectionString", endsWith(
                        ";AccountKey=" + keys.get("secondaryReadonlyMasterKey") + ";"));
        given().post(account("cosmos-missing") + "/listKeys" + API).then().statusCode(404);
    }

    @Test
    void regeneratingAKeyReplacesThatKeyAlone() {
        createAccount("cosmos-rotate");
        Map<String, String> before = given().post(account("cosmos-rotate") + "/listKeys" + API).then()
                .statusCode(200).extract().jsonPath().getMap("$", String.class, String.class);

        given().contentType("application/json").body("{\"keyKind\": \"primary\"}")
                .post(account("cosmos-rotate") + "/regenerateKey" + API).then().statusCode(202);
        given().contentType("application/json").body("{\"keyKind\": \"secondaryReadonly\"}")
                .post(account("cosmos-rotate") + "/regenerateKey" + API).then().statusCode(202);

        Map<String, String> after = given().post(account("cosmos-rotate") + "/listKeys" + API).then()
                .statusCode(200).extract().jsonPath().getMap("$", String.class, String.class);
        assertNotEquals(before.get("primaryMasterKey"), after.get("primaryMasterKey"));
        assertEquals(64, Base64.getDecoder().decode(after.get("primaryMasterKey")).length);
        assertEquals(before.get("secondaryMasterKey"), after.get("secondaryMasterKey"));
        assertEquals(before.get("primaryReadonlyMasterKey"), after.get("primaryReadonlyMasterKey"));
        assertNotEquals(before.get("secondaryReadonlyMasterKey"), after.get("secondaryReadonlyMasterKey"));
    }

    /** The path and query of an absolute URL a header gave. */
    static String pathOf(String url) {
        URI uri = URI.create(url);
        return uri.getRawPath() + "?" + uri.getRawQuery();
    }

    @Test
    void regeneratingAKeyIsALongRunningOperationThatHasSucceeded() {
        // DatabaseAccounts_RegenerateKey, as a 2026 recording answers it: 202 {"status": "Enqueued"}, the operation's
        // status under the account's location, its result under the action; both read Succeeded.
        createAccount("cosmos-lro");
        Response accepted = given().contentType("application/json").body("{\"keyKind\": \"primary\"}")
                .post(account("cosmos-lro") + "/regenerateKey" + API).then().statusCode(202)
                .body("status", equalTo("Enqueued"))
                .extract().response();
        String status = pathOf(accepted.header("Azure-AsyncOperation"));
        String result = pathOf(accepted.header("Location"));
        assertTrue(status.startsWith("/subscriptions/" + SUB
                + "/providers/Microsoft.DocumentDB/locations/eastus/operationsStatus/"), status);
        assertTrue(result.startsWith(account("cosmos-lro") + "/regenerateKey/operationResults/"), result);
        assertTrue(status.endsWith(API.substring(1)) && result.endsWith(API.substring(1)), status + " " + result);

        given().get(status).then().statusCode(200).body("status", equalTo("Succeeded"));
        given().get(result).then().statusCode(200).body("status", equalTo("Succeeded"));
        given().get("/subscriptions/" + SUB + "/providers/Microsoft.DocumentDB/locations/eastus/operationsStatus/"
                + UUID.randomUUID() + API).then().statusCode(404);
    }

    @Test
    void anAccountWriteAnswersItsLongRunningOperation() {
        // DatabaseAccounts_CreateOrUpdate and _Update, as 2025 and 2026 recordings answer them: 200 with the account
        // Creating or Updating, the operation's status under the account's location, its result under the account,
        // which the REST spec gives as the account (final-state-via: location).
        Response created = put(account("cosmos-lro-account"), ACCOUNT_BODY);
        created.then().statusCode(200).body("properties.provisioningState", equalTo("Creating"));
        String status = pathOf(created.header("Azure-AsyncOperation"));
        String result = pathOf(created.header("Location"));
        assertTrue(status.startsWith("/subscriptions/" + SUB
                + "/providers/Microsoft.DocumentDB/locations/eastus/operationsStatus/"), status);
        assertTrue(result.startsWith(account("cosmos-lro-account") + "/operationResults/"), result);
        given().get(status).then().statusCode(200).body("status", equalTo("Succeeded"));
        given().get(result).then().statusCode(200)
                .body("id", equalTo(account("cosmos-lro-account")))
                .body("properties.provisioningState", equalTo("Succeeded"));

        Response patched = given().contentType("application/json").body("{\"tags\": {\"env\": \"prod\"}}")
                .patch(account("cosmos-lro-account") + API);
        patched.then().statusCode(200).body("properties.provisioningState", equalTo("Updating"));
        given().get(pathOf(patched.header("Location"))).then().statusCode(200).body("tags.env", equalTo("prod"));
        assertNotNull(patched.header("Azure-AsyncOperation"));
    }

    @Test
    void deletingAnAccountIsALongRunningOperationWhoseResultIsUnderItsLocation() {
        // DatabaseAccounts_Delete, as a 2026 recording answers it: 202 {"status": "Enqueued"}, the result under the
        // location's operationResults, answering 200 with no body.
        createAccount("cosmos-lro-gone");
        Response deleted = given().delete(account("cosmos-lro-gone") + API);
        deleted.then().statusCode(202).body("status", equalTo("Enqueued"));
        String result = pathOf(deleted.header("Location"));
        assertTrue(result.startsWith("/subscriptions/" + SUB
                + "/providers/Microsoft.DocumentDB/locations/eastus/operationResults/"), result);
        given().get(pathOf(deleted.header("Azure-AsyncOperation"))).then().statusCode(200)
                .body("status", equalTo("Succeeded"));
        assertEquals("", given().get(result).then().statusCode(200).extract().asString());

        given().delete(account("cosmos-lro-gone") + API).then().statusCode(204);
    }

    @Test
    void databaseContainerAndThroughputWritesAreLongRunningOperations() {
        // SqlResources writes, as 2026 recordings answer them: 202 {"status": "Enqueued"} with both URLs; a PUT's
        // result is the resource (the REST spec's final state), a delete's is 204.
        createAccount("cosmos-lro-children");
        Response database = put(database("cosmos-lro-children", "shop"),
                "{\"properties\": {\"resource\": {\"id\": \"shop\"}, \"options\": {\"throughput\": 400}}}");
        written(database).body("id", equalTo(database("cosmos-lro-children", "shop")));
        assertTrue(pathOf(database.header("Azure-AsyncOperation")).startsWith("/subscriptions/" + SUB
                + "/providers/Microsoft.DocumentDB/locations/eastus/operationsStatus/"));
        assertTrue(pathOf(database.header("Location"))
                .startsWith(database("cosmos-lro-children", "shop") + "/operationResults/"));

        written(put(container("cosmos-lro-children", "shop", "orders"), CONTAINER_BODY))
                .body("properties.resource.id", equalTo("orders"));
        written(put(database("cosmos-lro-children", "shop") + "/throughputSettings/default",
                "{\"properties\": {\"resource\": {\"throughput\": 600}}}"))
                .body("properties.resource.throughput", equalTo(600));

        for (String deleted : new String[] {container("cosmos-lro-children", "shop", "orders"),
                database("cosmos-lro-children", "shop")}) {
            Response accepted = given().delete(deleted + API);
            accepted.then().statusCode(202).body("status", equalTo("Enqueued"));
            assertTrue(pathOf(accepted.header("Location")).startsWith(deleted + "/operationResults/"));
            given().get(pathOf(accepted.header("Azure-AsyncOperation"))).then().statusCode(200)
                    .body("status", equalTo("Succeeded"));
            given().get(pathOf(accepted.header("Location"))).then().statusCode(204);
        }
    }

    @Test
    void regeneratingAKeyOfNoKindOrOfAMissingAccountIsRefused() {
        createAccount("cosmos-badkind");

        given().contentType("application/json").body("{\"keyKind\": \"tertiary\"}")
                .post(account("cosmos-badkind") + "/regenerateKey" + API).then().statusCode(400)
                .body("error.code", equalTo("BadRequest"));
        given().contentType("application/json").body("{}")
                .post(account("cosmos-badkind") + "/regenerateKey" + API).then().statusCode(400);
        given().contentType("application/json").body("{\"keyKind\": \"primary\"}")
                .post(account("cosmos-nowhere") + "/regenerateKey" + API).then().statusCode(404);
    }

    @Test
    void anAccountCreatedAgainUnderItsNameGetsNewKeys() {
        createAccount("cosmos-reborn");
        String secondary = given().post(account("cosmos-reborn") + "/listKeys" + API).then().statusCode(200)
                .extract().path("secondaryMasterKey");

        given().delete(account("cosmos-reborn") + API).then().statusCode(202);
        createAccount("cosmos-reborn");

        given().post(account("cosmos-reborn") + "/listKeys" + API).then().statusCode(200)
                .body("secondaryMasterKey", not(equalTo(secondary)));
    }

    @Test
    void outsideStrictModeTheDataPlaneServesAnyKey() {
        createAccount("cosmos-lax");

        given().header("Authorization", "type%3Dmaster%26ver%3D1.0%26sig%3Dbm90LWEta2V5")
                .header("x-ms-date", "Tue, 15 Dec 2026 10:00:00 GMT")
                .get("/cosmos-lax-cosmos/dbs").then().statusCode(200);
    }

    @Test
    void deletingAnAccountRemovesItsDataPlaneDatabases() {
        createAccount("cosmos-gone");
        createDatabase("cosmos-gone", "inventory");
        given().get("/cosmos-gone-cosmos/dbs/inventory").then().statusCode(200);

        given().delete(account("cosmos-gone") + API).then().statusCode(202);

        given().get(account("cosmos-gone") + API).then().statusCode(404);
        given().get("/cosmos-gone-cosmos/dbs/inventory").then().statusCode(404);
        given().delete(account("cosmos-gone") + API).then().statusCode(204);
        createAccount("cosmos-gone");
    }

    // ── SQL databases and containers ─────────────────────────────────────────

    @Test
    void aDatabaseAndContainerMadeThroughArmAreServedByTheDataPlane() {
        createAccount("cosmos-arm");
        createDatabase("cosmos-arm", "shop");
        written(put(container("cosmos-arm", "shop", "orders"), CONTAINER_BODY))
                .body("id", equalTo(container("cosmos-arm", "shop", "orders")))
                .body("type", equalTo("Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers"))
                .body("properties.resource.id", equalTo("orders"))
                .body("properties.resource.partitionKey.paths", containsInAnyOrder("/customerId"))
                .body("properties.resource.partitionKey", not(hasKey("version")))
                .body("properties.resource._rid", not(nullValue()));

        given().get("/cosmos-arm-cosmos/dbs/shop").then().statusCode(200).body("id", equalTo("shop"));
        given().get("/cosmos-arm-cosmos/dbs/shop/colls/orders").then().statusCode(200)
                .body("partitionKey.paths", containsInAnyOrder("/customerId"));
    }

    @Test
    void aDatabaseAndContainerMadeThroughTheDataPlaneAreListedByArm() {
        createAccount("cosmos-sdk");
        given().contentType("application/json").body("{\"id\": \"catalog\"}")
                .post("/cosmos-sdk-cosmos/dbs").then().statusCode(201);
        given().contentType("application/json")
                .body("{\"id\": \"items\", \"partitionKey\": {\"paths\": [\"/sku\"], \"kind\": \"Hash\"}}")
                .post("/cosmos-sdk-cosmos/dbs/catalog/colls").then().statusCode(201);

        given().get(account("cosmos-sdk") + "/sqlDatabases" + API).then().statusCode(200)
                .body("value.name", containsInAnyOrder("catalog"));
        given().get(database("cosmos-sdk", "catalog") + API).then().statusCode(200)
                .body("properties.resource.id", equalTo("catalog"));
        given().get(container("cosmos-sdk", "catalog", "items") + API).then().statusCode(200)
                .body("properties.resource.partitionKey.paths", containsInAnyOrder("/sku"))
                .body("properties.resource.partitionKey.version", equalTo(2));
        given().get(database("cosmos-sdk", "catalog") + "/containers" + API).then().statusCode(200)
                .body("value.name", containsInAnyOrder("items"));
    }

    @Test
    void puttingAContainerAgainReplacesItButKeepsItsPartitionKey() {
        createAccount("cosmos-replace");
        createDatabase("cosmos-replace", "shop");
        put(container("cosmos-replace", "shop", "orders"), CONTAINER_BODY).then().statusCode(202);

        written(put(container("cosmos-replace", "shop", "orders"), CONTAINER_BODY.replace("\"kind\": \"Hash\"}",
                "\"kind\": \"Hash\"}, \"defaultTtl\": 60")))
                .body("properties.resource.defaultTtl", equalTo(60));
        put(container("cosmos-replace", "shop", "orders"), CONTAINER_BODY.replace("/customerId", "/region"))
                .then().statusCode(400)
                .body("error.code", equalTo("BadRequest"));
    }

    @Test
    void settingThroughputOnADataPlaneContainerKeepsItsPartitionKeyVersion() {
        createAccount("cosmos-sdk-ru");
        given().contentType("application/json").body("{\"id\": \"catalog\"}")
                .post("/cosmos-sdk-ru-cosmos/dbs").then().statusCode(201);
        given().contentType("application/json")
                .body("{\"id\": \"items\", \"partitionKey\": {\"paths\": [\"/sku\"], \"kind\": \"Hash\"}}")
                .post("/cosmos-sdk-ru-cosmos/dbs/catalog/colls").then().statusCode(201);

        put(container("cosmos-sdk-ru", "catalog", "items") + "/throughputSettings/default",
                "{\"properties\": {\"resource\": {\"throughput\": 400}}}").then().statusCode(202);

        given().get(container("cosmos-sdk-ru", "catalog", "items") + API).then().statusCode(200)
                .body("properties.resource.partitionKey.version", equalTo(2));
    }

    @Test
    void anAnalyticalStorageTtlCanBeChangedOnReplace() {
        createAccount("cosmos-analytics");
        createDatabase("cosmos-analytics", "shop");
        String withTtl = "{\"properties\": {\"resource\": {\"id\": \"orders\", \"partitionKey\": {\"paths\":"
                + " [\"/customerId\"], \"kind\": \"Hash\"}, \"analyticalStorageTtl\": %d}, \"options\": {}}}";
        written(put(container("cosmos-analytics", "shop", "orders"), String.format(withTtl, -1)))
                .body("properties.resource.analyticalStorageTtl", equalTo(-1));

        written(put(container("cosmos-analytics", "shop", "orders"), String.format(withTtl, 3600)))
                .body("properties.resource.analyticalStorageTtl", equalTo(3600));
        written(put(container("cosmos-analytics", "shop", "orders"), CONTAINER_BODY))
                .body("properties.resource.analyticalStorageTtl", equalTo(3600));
    }

    @Test
    void anAccountNeedsOneLocationAtFailoverPriorityZero() {
        put(account("cosmos-nowrite"), ACCOUNT_BODY.replace("\"failoverPriority\": 0", "\"failoverPriority\": 1"))
                .then().statusCode(400)
                .body("error.code", equalTo("BadRequest"));
        put(account("cosmos-twice"), ACCOUNT_BODY.replace(
                "\"failoverPriority\": 0, \"isZoneRedundant\": false}",
                "\"failoverPriority\": 0}, {\"locationName\": \"West US\", \"failoverPriority\": 0}"))
                .then().statusCode(400);
        given().get(account("cosmos-nowrite") + API).then().statusCode(404);

        put(account("cosmos-two-regions"), ACCOUNT_BODY.replace(
                "\"failoverPriority\": 0, \"isZoneRedundant\": false}",
                "\"failoverPriority\": 0}, {\"locationName\": \"West US\", \"failoverPriority\": 1}"))
                .then().statusCode(200)
                .body("properties.writeLocations.locationName", containsInAnyOrder("eastus"))
                .body("properties.readLocations.locationName", containsInAnyOrder("eastus", "westus"));
    }

    @Test
    void aDatabaseThroughputIsTypedAsOneWhateverItsResourceGroupIsCalled() {
        String database = accounts(SUB, "containers") + "/cosmos-typed/sqlDatabases/shop";
        put(accounts(SUB, "containers") + "/cosmos-typed", ACCOUNT_BODY).then().statusCode(200);
        put(database, "{\"properties\": {\"resource\": {\"id\": \"shop\"}, \"options\": {\"throughput\": 400}}}")
                .then().statusCode(202);

        given().get(database + "/throughputSettings/default" + API).then().statusCode(200)
                .body("type", equalTo("Microsoft.DocumentDB/databaseAccounts/sqlDatabases/throughputSettings"));
    }

    @Test
    void containersAndDatabasesNamedApartOnlyByCaseKeepTheirOwnSettings() {
        createAccount("cosmos-case");
        put(database("cosmos-case", "Shop"), "{\"properties\": {\"resource\": {\"id\": \"Shop\"},"
                + " \"options\": {\"throughput\": 500}}}").then().statusCode(202);
        put(database("cosmos-case", "shop"), "{\"properties\": {\"resource\": {\"id\": \"shop\"},"
                + " \"options\": {\"throughput\": 700}}}").then().statusCode(202);
        String withThroughput = "{\"properties\": {\"resource\": {\"id\": \"%s\", \"partitionKey\":"
                + " {\"paths\": [\"/customerId\"], \"kind\": \"Hash\"}}, \"options\": {\"throughput\": %d}}}";
        put(container("cosmos-case", "shop", "Items"), String.format(withThroughput, "Items", 400))
                .then().statusCode(202);
        put(container("cosmos-case", "shop", "items"), String.format(withThroughput, "items", 800))
                .then().statusCode(202);

        given().get(database("cosmos-case", "Shop") + "/throughputSettings/default" + API).then().statusCode(200)
                .body("properties.resource.throughput", equalTo(500));
        given().get(database("cosmos-case", "shop") + "/throughputSettings/default" + API).then().statusCode(200)
                .body("properties.resource.throughput", equalTo(700));
        given().get(container("cosmos-case", "shop", "Items") + "/throughputSettings/default" + API).then()
                .statusCode(200).body("properties.resource.throughput", equalTo(400));

        given().delete(container("cosmos-case", "shop", "items") + API).then().statusCode(202);
        given().delete(database("cosmos-case", "Shop") + API).then().statusCode(202);
        given().get(container("cosmos-case", "shop", "Items") + "/throughputSettings/default" + API).then()
                .statusCode(200).body("properties.resource.throughput", equalTo(400));
        given().get(database("cosmos-case", "shop") + "/throughputSettings/default" + API).then().statusCode(200)
                .body("properties.resource.throughput", equalTo(700));
    }

    @Test
    void aContainerWithoutAPartitionKeyIsRefused() {
        createAccount("cosmos-nopk");
        createDatabase("cosmos-nopk", "shop");

        put(container("cosmos-nopk", "shop", "orders"), "{\"properties\": {\"resource\": {\"id\": \"orders\"}}}")
                .then().statusCode(400)
                .body("error.code", equalTo("BadRequest"));
        put(container("cosmos-nopk", "shop", "orders"), "{\"properties\": {\"resource\": {\"id\": \"orders\","
                + " \"partitionKey\": {\"paths\": [], \"kind\": \"Hash\"}}}}").then().statusCode(400);
        given().get("/cosmos-nopk-cosmos/dbs/shop/colls/orders").then().statusCode(404);
    }

    /**
     * A database PUT racing the delete of its account either lands first and goes with the account, or finds the
     * account gone: the data plane never keeps a database of a deleted account.
     */
    @Test
    void aDatabaseCreatedWhileItsAccountIsDeletedDoesNotOutliveIt() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            for (int round = 0; round < 20; round++) {
                createAccount("cosmos-race");
                CountDownLatch start = new CountDownLatch(1);
                Future<Integer> create = pool.submit(() -> {
                    start.await();
                    return put(database("cosmos-race", "shop"),
                            "{\"properties\": {\"resource\": {\"id\": \"shop\"}}}").statusCode();
                });
                Future<Integer> delete = pool.submit(() -> {
                    start.await();
                    return given().delete(account("cosmos-race") + API).statusCode();
                });
                start.countDown();
                assertEquals(202, delete.get(30, TimeUnit.SECONDS));
                int created = create.get(30, TimeUnit.SECONDS);
                assertTrue(created == 202 || created == 404, "database PUT answered " + created);

                given().get("/cosmos-race-cosmos/dbs/shop").then().statusCode(404);
            }
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void aSystemAssignedIdentityGetsAPrincipalThatUpdatesKeep() {
        String withIdentity = ACCOUNT_BODY.replace("\"tags\":", "\"identity\": {\"type\": \"SystemAssigned\"}, \"tags\":");
        String principal = put(account("cosmos-msi"), withIdentity).then().statusCode(200)
                .body("identity.type", equalTo("SystemAssigned"))
                .body("identity.tenantId", notNullValue())
                .extract().path("identity.principalId");
        assertNotNull(principal);

        put(account("cosmos-msi"), withIdentity).then().statusCode(200)
                .body("identity.principalId", equalTo(principal));
        given().contentType("application/json").body("{\"identity\": {\"type\": \"SystemAssigned\"}}")
                .patch(account("cosmos-msi") + API).then().statusCode(200)
                .body("identity.principalId", equalTo(principal));
        given().contentType("application/json").body("{\"identity\": {\"type\": \"SystemAsigned\"}}")
                .patch(account("cosmos-msi") + API).then().statusCode(400);
        given().contentType("application/json").body("{\"identity\": {\"type\": \"None\"}}")
                .patch(account("cosmos-msi") + API).then().statusCode(200)
                .body("$", not(hasKey("identity")));
    }

    @Test
    void aServerlessAccountRefusesThroughputBeforeWriting() {
        put(account("cosmos-serverless"), ACCOUNT_BODY.replace("\"databaseAccountOfferType\": \"Standard\",",
                "\"databaseAccountOfferType\": \"Standard\", \"capabilities\": [{\"name\": \"EnableServerless\"}],"))
                .then().statusCode(200);

        put(database("cosmos-serverless", "shop"), "{\"properties\": {\"resource\": {\"id\": \"shop\"},"
                + " \"options\": {\"throughput\": 400}}}").then().statusCode(400);
        given().get("/cosmos-serverless-cosmos/dbs/shop").then().statusCode(404);

        createDatabase("cosmos-serverless", "shop");
        put(container("cosmos-serverless", "shop", "orders"), CONTAINER_BODY.replace("\"options\": {}",
                "\"options\": {\"autoscaleSettings\": {\"maxThroughput\": 4000}}")).then().statusCode(400);
        given().get("/cosmos-serverless-cosmos/dbs/shop/colls/orders").then().statusCode(404);
        put(container("cosmos-serverless", "shop", "orders"), CONTAINER_BODY).then().statusCode(202);
    }

    @Test
    void aThroughputIsOneWholeNumberInOneMode() {
        createAccount("cosmos-ru");
        createDatabase("cosmos-ru", "shop");
        put(container("cosmos-ru", "shop", "orders"), CONTAINER_BODY.replace("\"options\": {}",
                "\"options\": {\"throughput\": 400.5}")).then().statusCode(400);
        put(container("cosmos-ru", "shop", "orders"), CONTAINER_BODY.replace("\"options\": {}",
                "\"options\": {\"throughput\": 4000000000}")).then().statusCode(400);
        given().get("/cosmos-ru-cosmos/dbs/shop/colls/orders").then().statusCode(404);

        put(container("cosmos-ru", "shop", "orders"), CONTAINER_BODY).then().statusCode(202);
        put(container("cosmos-ru", "shop", "orders") + "/throughputSettings/default", "{\"properties\": {\"resource\":"
                + " {\"throughput\": 400, \"autoscaleSettings\": {\"maxThroughput\": 4000}}}}").then().statusCode(400);
        given().get(container("cosmos-ru", "shop", "orders") + "/throughputSettings/default" + API).then()
                .statusCode(404);
    }

    @Test
    void aChildOfAMissingParentIsRefused() {
        put(database("cosmos-none", "shop"), "{\"properties\": {\"resource\": {\"id\": \"shop\"}}}").then()
                .statusCode(404)
                .body("error.code", equalTo("ParentResourceNotFound"));

        createAccount("cosmos-orphan");
        put(container("cosmos-orphan", "missing", "orders"), CONTAINER_BODY).then().statusCode(404)
                .body("error.code", equalTo("ParentResourceNotFound"));
    }

    @Test
    void deletingAContainerAndADatabaseRemovesThemFromTheDataPlane() {
        createAccount("cosmos-del");
        createDatabase("cosmos-del", "shop");
        put(container("cosmos-del", "shop", "orders"), CONTAINER_BODY).then().statusCode(202);

        given().delete(container("cosmos-del", "shop", "orders") + API).then().statusCode(202);
        given().get("/cosmos-del-cosmos/dbs/shop/colls/orders").then().statusCode(404);
        given().get(container("cosmos-del", "shop", "orders") + API).then().statusCode(404);
        // ARM's resource provider contract: deleting what is not there is 204.
        given().delete(container("cosmos-del", "shop", "orders") + API).then().statusCode(204);

        given().delete(database("cosmos-del", "shop") + API).then().statusCode(202);
        given().get("/cosmos-del-cosmos/dbs/shop").then().statusCode(404);
        given().get(database("cosmos-del", "shop") + API).then().statusCode(404);
        given().delete(database("cosmos-del", "shop") + API).then().statusCode(204);
    }

    @Test
    void aMissingDatabaseOrContainerAnswersTheDataPlanesNotFound() {
        // SqlResources_GetSqlDatabase and _GetSqlContainer on a missing one, as 2026 recordings answer them: no ARM
        // error envelope, but the data plane's NotFound, wrapped twice, ending in the resource's link.
        createAccount("cosmos-nf");
        createDatabase("cosmos-nf", "shop");
        accountGone(given().get(account("cosmos-nf-none") + API).then().statusCode(404));

        String database = given().get(database("cosmos-nf", "stock") + API).then().statusCode(404)
                .contentType(startsWith("application/json"))
                .body("$", not(hasKey("error")))
                .body("code", equalTo("NotFound"))
                .extract().path("message");
        assertTrue(DATA_PLANE_NOT_FOUND.matcher(database).matches(), database);
        assertTrue(database.endsWith(", Request URI: /dbs/stock, RequestStats: , SDK: "
                + "Microsoft.Azure.Documents.Common/2.14.0"), database);

        String container = given().get(container("cosmos-nf", "shop", "orders") + API).then().statusCode(404)
                .body("code", equalTo("NotFound")).extract().path("message");
        assertTrue(DATA_PLANE_NOT_FOUND.matcher(container).matches(), container);
        assertTrue(container.contains(", Request URI: /dbs/shop/colls/orders, RequestStats: "), container);
    }

    /** What a missing account answers: ARM's own envelope, as recorded. */
    private static void accountGone(ValidatableResponse response) {
        response.body("error.code", equalTo("ResourceNotFound"));
    }

    /** The recorded message, its ids and replica aside. */
    private static final java.util.regex.Pattern DATA_PLANE_NOT_FOUND = java.util.regex.Pattern.compile(
            "Message: \\{\"code\":\"NotFound\",\"message\":\"Message: \\{\\\\\"Errors\\\\\":\\[\\\\\"Resource Not"
            + " Found\\. Learn more: https://aka\\.ms/cosmosdb-tsg-not-found\\\\\"\\]\\}\\\\r\\\\nActivityId: [0-9a-f-]{36},"
            + " Request URI: /apps/[0-9a-f-]{36}/services/[0-9a-f-]{36}/partitions/[0-9a-f-]{36}/replicas/[0-9]+s,"
            + " RequestStats: , SDK: Microsoft\\.Azure\\.Documents\\.Common/2\\.14\\.0\"\\}, Request URI: /dbs/[^,]+,"
            + " RequestStats: , SDK: Microsoft\\.Azure\\.Documents\\.Common/2\\.14\\.0");

    // ── Throughput ───────────────────────────────────────────────────────────

    @Test
    void aThroughputSentAsAStringIsReadAsTheNumber() {
        createAccount("cosmos-cli");
        createDatabase("cosmos-cli", "shop");
        // The body az cosmosdb sql container create --throughput 400 sends.
        written(put(container("cosmos-cli", "shop", "orders"), "{\"properties\": {\"options\": {\"throughput\": \"400\"},"
                + " \"resource\": {\"id\": \"orders\", \"partitionKey\": {\"paths\": [\"/category\"],"
                + " \"kind\": \"Hash\"}}}}"))
                .body("properties.options.throughput", equalTo(400));

        given().get(container("cosmos-cli", "shop", "orders") + API).then()
                .statusCode(200)
                .body("properties.options.throughput", equalTo(400));
        given().get(container("cosmos-cli", "shop", "orders") + "/throughputSettings/default" + API).then()
                .statusCode(200)
                .body("properties.resource.throughput", equalTo(400));
        put(database("cosmos-cli", "auto"), "{\"properties\": {\"options\": {\"autoscaleSettings\":"
                + " {\"maxThroughput\": \"4000\", \"note\": \"kept\"}}, \"resource\": {\"id\": \"auto\"}}}")
                .then().statusCode(202);
        given().get(database("cosmos-cli", "auto") + API).then()
                .statusCode(200)
                .body("properties.options.autoscaleSettings.maxThroughput", equalTo(4000))
                .body("properties.options.autoscaleSettings.note", equalTo("kept"));
        put(container("cosmos-cli", "shop", "orders"), "{\"properties\": {\"options\": {\"throughput\": \"many\"},"
                + " \"resource\": {\"id\": \"orders\", \"partitionKey\": {\"paths\": [\"/category\"]}}}}")
                .then().statusCode(400);
    }

    @Test
    void throughputIsAnsweredOnlyWhenSetAndCanBeUpdated() {
        createAccount("cosmos-ru");
        createDatabase("cosmos-ru", "shared");
        given().get(database("cosmos-ru", "shared") + "/throughputSettings/default" + API).then().statusCode(404);

        put(database("cosmos-ru", "provisioned"),
                "{\"properties\": {\"resource\": {\"id\": \"provisioned\"}, \"options\": {\"throughput\": 400}}}")
                .then().statusCode(202);
        given().get(database("cosmos-ru", "provisioned") + "/throughputSettings/default" + API).then()
                .statusCode(200)
                .body("name", equalTo("default"))
                .body("properties.resource.throughput", equalTo(400));

        written(put(database("cosmos-ru", "provisioned") + "/throughputSettings/default",
                "{\"properties\": {\"resource\": {\"throughput\": 800}}}"))
                .body("properties.resource.throughput", equalTo(800));
        put(database("cosmos-ru", "provisioned"),
                "{\"properties\": {\"resource\": {\"id\": \"provisioned\"}, \"options\": {}}}").then().statusCode(202);
        given().get(database("cosmos-ru", "provisioned") + "/throughputSettings/default" + API).then()
                .statusCode(200)
                .body("properties.resource.throughput", equalTo(800));
    }
}
