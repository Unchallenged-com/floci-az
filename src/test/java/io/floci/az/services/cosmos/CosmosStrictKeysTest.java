package io.floci.az.services.cosmos;

import io.floci.az.services.entra.EntraStore;
import io.floci.az.services.entra.TokenIssuer;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.startsWith;

/**
 * {@code parity-overrides.strict-cosmos-keys}: the NoSQL data plane serves a request only when a current key of the
 * account signed it, or when it carries a token this emulator's Entra issued for Cosmos DB. The requests are signed
 * the way Learn's "Access control on Azure Cosmos DB resources" builds a master key token.
 */
@QuarkusTest
@TestProfile(CosmosStrictKeysTest.Profile.class)
@DisplayName("Cosmos DB: parity-overrides.strict-cosmos-keys checks the data plane's caller")
class CosmosStrictKeysTest {

    public static class Profile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("floci-az.parity-overrides.strict-cosmos-keys", "true");
        }
    }

    private static final String SUB = "17900000-0000-4000-8000-000000000003";
    private static final String API = "?api-version=2024-05-15";
    private static final String TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String ACCOUNT_BODY = "{\"location\": \"eastus\", \"kind\": \"GlobalDocumentDB\","
            + " \"properties\": {\"databaseAccountOfferType\": \"Standard\","
            + " \"locations\": [{\"locationName\": \"East US\", \"failoverPriority\": 0}]}}";
    private static final String OTHER_KEY = Base64.getEncoder().encodeToString(new byte[64]);

    @BeforeEach
    void reset() {
        given().post("/_floci/state/reset").then().statusCode(200);
    }

    private static String armAccount(String name) {
        return "/subscriptions/" + SUB + "/resourceGroups/rg/providers/Microsoft.DocumentDB/databaseAccounts/" + name;
    }

    private static Map<String, String> createAccount(String name) {
        given().contentType("application/json").body(ACCOUNT_BODY).put(armAccount(name) + API).then().statusCode(200);
        return given().post(armAccount(name) + "/listKeys" + API).then().statusCode(200)
                .extract().jsonPath().getMap("$", String.class, String.class);
    }

    private static String now() {
        return DateTimeFormatter.RFC_1123_DATE_TIME.format(ZonedDateTime.now(ZoneOffset.UTC));
    }

    /** The master key token of Learn's example: HMAC-SHA256 of the lowercase verb, type, link and date. */
    static String masterToken(String key, String verb, String resourceType, String resourceLink, String date) {
        String payload = verb.toLowerCase(Locale.ROOT) + "\n" + resourceType + "\n" + resourceLink + "\n"
                + date.toLowerCase(Locale.ROOT) + "\n" + "\n";
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(Base64.getDecoder().decode(key), "HmacSHA256"));
            String signature = Base64.getEncoder().encodeToString(
                    mac.doFinal(payload.getBytes(StandardCharsets.UTF_8)));
            return URLEncoder.encode("type=master&ver=1.0&sig=" + signature, StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static RequestSpecification signed(String key, String verb, String type, String link) {
        String date = now();
        return given().header("x-ms-date", date).header("Authorization", masterToken(key, verb, type, link, date));
    }

    private static String aadToken(String resource) {
        String token = given().formParam("grant_type", "client_credentials")
                .formParam("client_id", EntraStore.DEV_CLIENT_ID)
                .formParam("client_secret", EntraStore.DEV_CLIENT_SECRET)
                .formParam("scope", resource + "/.default")
                .when().post("/" + TENANT + "/oauth2/v2.0/token")
                .then().statusCode(200).extract().path("access_token");
        return URLEncoder.encode("type=aad&ver=1.0&sig=" + token, StandardCharsets.UTF_8);
    }

    @Test
    void theEmulatorKeySignsForAnAccountWhoseKeysWereNeverListed() {
        signed(CosmosArmService.EMULATOR_KEY, "GET", "dbs", "").get("/dataonly-cosmos/dbs").then().statusCode(200);
        signed(CosmosArmService.EMULATOR_KEY, "GET", "", "").get("/dataonly-cosmos/").then().statusCode(200);
    }

    @Test
    void eachCurrentKeySignsAndTheNamesInTheLinkAreTheResources() {
        Map<String, String> keys = createAccount("strict-each");
        String base = "/strict-each-cosmos";

        signed(keys.get("secondaryMasterKey"), "POST", "dbs", "").contentType("application/json")
                .body("{\"id\":\"Orders\"}").post(base + "/dbs").then().statusCode(201);
        signed(keys.get("primaryMasterKey"), "POST", "colls", "dbs/Orders").contentType("application/json")
                .body("{\"id\":\"items\",\"partitionKey\":{\"paths\":[\"/pk\"],\"kind\":\"Hash\"}}")
                .post(base + "/dbs/Orders/colls").then().statusCode(201);
        signed(keys.get("primaryMasterKey"), "POST", "docs", "dbs/Orders/colls/items")
                .header("x-ms-documentdb-partitionkey", "[\"a\"]").contentType("application/json")
                .body("{\"id\":\"one\",\"pk\":\"a\"}").post(base + "/dbs/Orders/colls/items/docs")
                .then().statusCode(201);
        signed(keys.get("primaryReadonlyMasterKey"), "GET", "docs", "dbs/Orders/colls/items/docs/one")
                .header("x-ms-documentdb-partitionkey", "[\"a\"]")
                .get(base + "/dbs/Orders/colls/items/docs/one").then().statusCode(200);
        signed(keys.get("secondaryReadonlyMasterKey"), "GET", "colls", "dbs/Orders/colls/items")
                .get(base + "/dbs/Orders/colls/items").then().statusCode(200);
    }

    @Test
    void aRequestWithoutAuthorizationIsUnauthorized() {
        given().header("x-ms-date", now()).get("/dataonly-cosmos/dbs").then().statusCode(401)
                .body("code", equalTo("Unauthorized"))
                .body("message", equalTo(
                        "Required Header authorization is missing. Ensure a valid Authorization token is passed."));
    }

    @Test
    void aMasterTokenWithoutADateIsUnauthorized() {
        given().header("Authorization", masterToken(CosmosArmService.EMULATOR_KEY, "GET", "dbs", "", ""))
                .get("/dataonly-cosmos/dbs").then().statusCode(401)
                .body("code", equalTo("Unauthorized"))
                .body("message", equalTo(
                        "Authorization token mandates Date headers. Please pass in RFC 1123 style date format."));
    }

    @Test
    void aKeyThatIsNotTheAccountsIsUnauthorizedWithThePayloadTheServerSigned() {
        String date = now();
        given().header("x-ms-date", date).header("Authorization", masterToken(OTHER_KEY, "GET", "dbs", "", date))
                .get("/dataonly-cosmos/dbs").then().statusCode(401)
                .body("code", equalTo("Unauthorized"))
                .body("message", equalTo("The input authorization token can't serve the request. The wrong key is "
                        + "being used or the expected payload is not built as per the protocol. For more info: "
                        + "https://aka.ms/cosmosdb-tsg-unauthorized. Server used the following payload to sign: "
                        + "'get\ndbs\n\n" + date.toLowerCase(Locale.ROOT) + "\n\n'"));
    }

    @Test
    void aSignatureForAnotherResourceIsUnauthorized() {
        Map<String, String> keys = createAccount("strict-other");
        signed(keys.get("primaryMasterKey"), "GET", "dbs", "dbs/a").get("/strict-other-cosmos/dbs/b")
                .then().statusCode(401).body("code", equalTo("Unauthorized"));
    }

    @Test
    void aReadOnlyKeyCannotWrite() {
        Map<String, String> keys = createAccount("strict-ro");

        signed(keys.get("primaryReadonlyMasterKey"), "GET", "dbs", "").get("/strict-ro-cosmos/dbs")
                .then().statusCode(200);
        signed(keys.get("primaryReadonlyMasterKey"), "POST", "dbs", "").contentType("application/json")
                .body("{\"id\":\"denied\"}").post("/strict-ro-cosmos/dbs").then().statusCode(401)
                .body("message", startsWith("The input authorization token can't serve the request."));
        signed(keys.get("primaryMasterKey"), "GET", "dbs", "dbs/denied").get("/strict-ro-cosmos/dbs/denied")
                .then().statusCode(404);
    }

    @Test
    void aRegeneratedKeyNoLongerSigns() {
        Map<String, String> keys = createAccount("strict-rotate");
        signed(keys.get("secondaryMasterKey"), "GET", "dbs", "").get("/strict-rotate-cosmos/dbs")
                .then().statusCode(200);

        given().contentType("application/json").body("{\"keyKind\": \"secondary\"}")
                .post(armAccount("strict-rotate") + "/regenerateKey" + API).then().statusCode(200);

        signed(keys.get("secondaryMasterKey"), "GET", "dbs", "").get("/strict-rotate-cosmos/dbs")
                .then().statusCode(401);
        String rotated = given().post(armAccount("strict-rotate") + "/listKeys" + API).then().statusCode(200)
                .extract().path("secondaryMasterKey");
        signed(rotated, "GET", "dbs", "").get("/strict-rotate-cosmos/dbs").then().statusCode(200);
        signed(keys.get("primaryMasterKey"), "GET", "dbs", "").get("/strict-rotate-cosmos/dbs")
                .then().statusCode(200);
    }

    @Test
    void anEntraTokenForCosmosIsServed() {
        given().header("Authorization", aadToken("https://cosmos.azure.com")).get("/dataonly-cosmos/dbs")
                .then().statusCode(200);
    }

    @Test
    void anEntraTokenForTheAccountHostWithoutItsPortIsServed() {
        // The Java SDK asks for scheme://host/.default of the endpoint: an Azure account endpoint has no port.
        given().header("Authorization", aadToken("http://localhost")).get("/dataonly-cosmos/dbs")
                .then().statusCode(200);
        given().header("Authorization", aadToken("http://elsewhere.example")).get("/dataonly-cosmos/dbs")
                .then().statusCode(401).body("code", equalTo("Unauthorized"));
        given().header("Authorization", aadToken("https://localhost")).get("/dataonly-cosmos/dbs")
                .then().statusCode(401).body("code", equalTo("Unauthorized"));
    }

    @Test
    void anEntraTokenForAnotherResourceOrNotSignedByTheEmulatorIsUnauthorized() {
        given().header("Authorization", aadToken("https://management.azure.com")).get("/dataonly-cosmos/dbs")
                .then().statusCode(401).body("code", equalTo("Unauthorized"));
        given().header("Authorization", URLEncoder.encode("type=aad&ver=1.0&sig=not.a.token", StandardCharsets.UTF_8))
                .get("/dataonly-cosmos/dbs").then().statusCode(401).body("code", equalTo("Unauthorized"));
    }

    @Inject
    TokenIssuer issuer;

    /** A token for Cosmos DB signed by the emulator, living {@code lifetimeSeconds} from now, with {@code claims}. */
    private String cosmosToken(long lifetimeSeconds, Map<String, Object> claims) {
        return issuer.issue(new TokenIssuer.TokenSpec(TENANT, "http://localhost/" + TENANT + "/v2.0",
                "https://cosmos.azure.com", "sub", "oid", EntraStore.DEV_CLIENT_ID, null, "2.0", "app",
                lifetimeSeconds), claims);
    }

    private static String aad(String token) {
        return URLEncoder.encode("type=aad&ver=1.0&sig=" + token, StandardCharsets.UTF_8);
    }

    @Test
    void aRefusedEntraTokenCarriesTheSubStatusOfTheCheckItFailed() {
        // The SDKs' SubStatusCodes, 401 user-side token errors.
        String valid = cosmosToken(3600, Map.of());
        String tampered = valid.substring(0, valid.lastIndexOf('.') + 1)
                + (valid.endsWith("A") ? "B" : "A") + valid.substring(valid.lastIndexOf('.') + 2);
        Map<String, String> subStatuses = Map.of(
                aad("not.a.token"), "5003",
                aad(tampered), "5004",
                aad(cosmosToken(3600, Map.of("nbf", Instant.now().plusSeconds(3600).getEpochSecond()))), "5005",
                aad(cosmosToken(-3600, Map.of())), "5006",
                aadToken("https://management.azure.com"), "5008");
        subStatuses.forEach((authorization, subStatus) -> given().header("Authorization", authorization)
                .get("/dataonly-cosmos/dbs").then().statusCode(401).body("code", equalTo("Unauthorized"))
                .header("x-ms-substatus", subStatus));
        given().header("Authorization", aad(valid)).get("/dataonly-cosmos/dbs").then().statusCode(200);
    }

    @Test
    void aResourceTokenIsUnauthorized() {
        given().header("x-ms-date", now())
                .header("Authorization", URLEncoder.encode("type=resource&ver=1.0&sig=abc", StandardCharsets.UTF_8))
                .get("/dataonly-cosmos/dbs").then().statusCode(401).body("code", equalTo("Unauthorized"));
    }

    @Test
    void aRefusedWriteStoresNothing() {
        String date = now();
        given().header("x-ms-date", date).header("Authorization", masterToken(OTHER_KEY, "POST", "dbs", "", date))
                .contentType("application/json").body("{\"id\":\"leaked\"}").post("/dataonly-cosmos/dbs")
                .then().statusCode(401);
        signed(CosmosArmService.EMULATOR_KEY, "GET", "dbs", "dbs/leaked").get("/dataonly-cosmos/dbs/leaked")
                .then().statusCode(404);
    }
}
