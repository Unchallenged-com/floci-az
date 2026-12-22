package io.floci.az.services.cosmos;

import io.floci.az.services.entra.EntraStore;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;

/**
 * Under {@code parity-overrides.strict-cosmos-keys}, what locks an account down to Entra ID: an account with
 * {@code disableLocalAuth} refuses master keys, an Entra token cannot manage databases, containers and scripts through
 * the data plane, and a token from another tenant than the account's is refused.
 */
@QuarkusTest
@TestProfile(CosmosLocalAuthTest.Profile.class)
@DisplayName("Cosmos DB: disableLocalAuth, management operations with Entra ID and the token's tenant")
class CosmosLocalAuthTest {

    public static class Profile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("floci-az.parity-overrides.strict-cosmos-keys", "true",
                    "floci-az.tenants[0].id", OTHER_TENANT,
                    "floci-az.tenants[0].display-name", "Other tenant",
                    "floci-az.tenants[0].default-domain", "other.example");
        }
    }

    private static final String SUB = "23100000-0000-4000-8000-000000000001";
    private static final String API = "?api-version=2024-05-15";
    private static final String TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String OTHER_TENANT = "23100000-7777-0000-0000-000000000000";
    private static final String LOCAL_AUTH_DISABLED =
            "Local Authorization is disabled. Use an AAD token to authorize all requests.";

    @BeforeEach
    void reset() {
        given().post("/_floci/state/reset").then().statusCode(200);
    }

    private static String armAccount(String name) {
        return "/subscriptions/" + SUB + "/resourceGroups/rg/providers/Microsoft.DocumentDB/databaseAccounts/" + name;
    }

    private static String createAccount(String name, boolean disableLocalAuth) {
        given().contentType("application/json")
                .body("{\"location\": \"eastus\", \"kind\": \"GlobalDocumentDB\", \"properties\": {"
                        + "\"databaseAccountOfferType\": \"Standard\", \"disableLocalAuth\": " + disableLocalAuth
                        + ", \"locations\": [{\"locationName\": \"East US\", \"failoverPriority\": 0}]}}")
                .put(armAccount(name) + API).then().statusCode(200);
        return given().post(armAccount(name) + "/listKeys" + API).then().statusCode(200)
                .extract().path("primaryMasterKey");
    }

    private static RequestSpecification master(String key, String verb, String type, String link) {
        String date = DateTimeFormatter.RFC_1123_DATE_TIME.format(ZonedDateTime.now(ZoneOffset.UTC));
        return given().header("x-ms-date", date)
                .header("Authorization", CosmosStrictKeysTest.masterToken(key, verb, type, link, date));
    }

    private static RequestSpecification entra(String tenant) {
        String token = given().formParam("grant_type", "client_credentials")
                .formParam("client_id", EntraStore.DEV_CLIENT_ID)
                .formParam("client_secret", EntraStore.DEV_CLIENT_SECRET)
                .formParam("scope", "https://cosmos.azure.com/.default")
                .when().post("/" + tenant + "/oauth2/v2.0/token")
                .then().statusCode(200).extract().path("access_token");
        return given().header("Authorization",
                URLEncoder.encode("type=aad&ver=1.0&sig=" + token, StandardCharsets.UTF_8));
    }

    private static String notAuthorizedByAad(String account, String request) {
        return "Request blocked by Auth " + account + " : The given request [" + request + "] cannot be authorized by"
                + " AAD token in data plane. Learn more: https://aka.ms/cosmos-native-rbac.";
    }

    /** A database and a container, made with the account's key as a management client would before Entra is used. */
    private static void createContainer(String key, String base) {
        master(key, "POST", "dbs", "").contentType("application/json").body("{\"id\":\"shop\"}")
                .post(base + "/dbs").then().statusCode(201);
        master(key, "POST", "colls", "dbs/shop").contentType("application/json")
                .body("{\"id\":\"orders\",\"partitionKey\":{\"paths\":[\"/pk\"],\"kind\":\"Hash\"}}")
                .post(base + "/dbs/shop/colls").then().statusCode(201);
    }

    @Test
    void anAccountWithLocalAuthDisabledRefusesItsKeysAndServesEntraTokens() {
        String key = createAccount("nolocal", true);

        master(key, "GET", "dbs", "").get("/nolocal-cosmos/dbs").then().statusCode(401)
                .header("x-ms-substatus", "5202")
                .body("code", equalTo("Unauthorized"))
                .body("message", equalTo(LOCAL_AUTH_DISABLED));
        master(key, "GET", "", "").get("/nolocal-cosmos/").then().statusCode(401)
                .body("message", equalTo(LOCAL_AUTH_DISABLED));
        entra(TENANT).get("/nolocal-cosmos/dbs").then().statusCode(200);
    }

    @Test
    void localAuthComesBackWhenTheAccountReenablesIt() {
        String key = createAccount("toggle", true);
        master(key, "GET", "dbs", "").get("/toggle-cosmos/dbs").then().statusCode(401);

        given().contentType("application/json").body("{\"properties\": {\"disableLocalAuth\": false}}")
                .patch(armAccount("toggle") + API).then().statusCode(200)
                .body("properties.disableLocalAuth", equalTo(false));

        master(key, "GET", "dbs", "").get("/toggle-cosmos/dbs").then().statusCode(200);
    }

    @Test
    void anEntraTokenCannotCreateReplaceOrDeleteDatabasesContainersOrScripts() {
        String key = createAccount("mgmt", false);
        createContainer(key, "/mgmt-cosmos");

        entra(TENANT).contentType("application/json").body("{\"id\":\"other\"}").post("/mgmt-cosmos/dbs")
                .then().statusCode(403)
                .header("x-ms-substatus", "5300")
                .body("code", equalTo("Forbidden"))
                .body("message", equalTo(notAuthorizedByAad("mgmt", "POST /dbs")));
        entra(TENANT).contentType("application/json")
                .body("{\"id\":\"more\",\"partitionKey\":{\"paths\":[\"/pk\"],\"kind\":\"Hash\"}}")
                .post("/mgmt-cosmos/dbs/shop/colls").then().statusCode(403)
                .body("message", equalTo(notAuthorizedByAad("mgmt", "POST /dbs/shop/colls")));
        entra(TENANT).contentType("application/json")
                .body("{\"id\":\"orders\",\"partitionKey\":{\"paths\":[\"/pk\"],\"kind\":\"Hash\"}}")
                .put("/mgmt-cosmos/dbs/shop/colls/orders").then().statusCode(403)
                .body("message", equalTo(notAuthorizedByAad("mgmt", "PUT /dbs/shop/colls/orders")));
        entra(TENANT).contentType("application/json").body("{\"id\":\"sp\",\"body\":\"function () {}\"}")
                .post("/mgmt-cosmos/dbs/shop/colls/orders/sprocs").then().statusCode(403)
                .body("message", equalTo(notAuthorizedByAad("mgmt", "POST /dbs/shop/colls/orders/sprocs")));
        entra(TENANT).delete("/mgmt-cosmos/dbs/shop").then().statusCode(403)
                .body("message", equalTo(notAuthorizedByAad("mgmt", "DELETE /dbs/shop")));

        master(key, "GET", "dbs", "dbs/other").get("/mgmt-cosmos/dbs/other").then().statusCode(404);
        master(key, "GET", "colls", "dbs/shop/colls/orders").get("/mgmt-cosmos/dbs/shop/colls/orders")
                .then().statusCode(200);
    }

    @Test
    void anEntraTokenReadsMetadataAndWritesItems() {
        String key = createAccount("data", false);
        createContainer(key, "/data-cosmos");

        entra(TENANT).get("/data-cosmos/").then().statusCode(200);
        entra(TENANT).get("/data-cosmos/dbs").then().statusCode(200);
        entra(TENANT).get("/data-cosmos/dbs/shop/colls/orders").then().statusCode(200);
        entra(TENANT).header("x-ms-documentdb-partitionkey", "[\"a\"]").contentType("application/json")
                .body("{\"id\":\"one\",\"pk\":\"a\"}").post("/data-cosmos/dbs/shop/colls/orders/docs")
                .then().statusCode(201);
        entra(TENANT).header("x-ms-documentdb-partitionkey", "[\"a\"]").contentType("application/json")
                .body("{\"id\":\"one\",\"pk\":\"a\",\"n\":2}").put("/data-cosmos/dbs/shop/colls/orders/docs/one")
                .then().statusCode(200);
        entra(TENANT).header("x-ms-documentdb-partitionkey", "[\"a\"]")
                .delete("/data-cosmos/dbs/shop/colls/orders/docs/one").then().statusCode(204);
    }

    @Test
    void aTokenFromAnotherTenantThanTheAccountsIsUnauthorized() {
        createAccount("tenanted", false);

        entra(OTHER_TENANT).get("/tenanted-cosmos/dbs").then().statusCode(401)
                .header("x-ms-substatus", "5007")
                .body("code", equalTo("Unauthorized"));
        entra(TENANT).get("/tenanted-cosmos/dbs").then().statusCode(200);
    }

    @Test
    void anAccountNamedInAnotherCaseInThePathKeepsItsLocalAuthAndTenant() {
        // Account names are case-insensitive, and an account's endpoint is a host name, which DNS reads that way.
        String key = createAccount("mixedcase", true);

        master(key, "GET", "dbs", "").get("/MixedCase-cosmos/dbs").then().statusCode(401)
                .header("x-ms-substatus", "5202")
                .body("message", equalTo(LOCAL_AUTH_DISABLED));
        entra(OTHER_TENANT).get("/MixedCase-cosmos/dbs").then().statusCode(401)
                .header("x-ms-substatus", "5007");
    }

    @Test
    void anAccountOnlyTheDataPlaneKnowsHasNoTenantToCompare() {
        entra(OTHER_TENANT).get("/dataonly-cosmos/dbs").then().statusCode(200);
    }
}
