package io.floci.az.services.appconfig;

import io.floci.az.services.entra.EntraStore;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.RestAssured;
import io.restassured.path.json.JsonPath;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.emptyString;
import static org.hamcrest.Matchers.equalTo;

/**
 * {@code parity-overrides.strict-data-roles} on the App Configuration data plane: a request with an Entra token is
 * served only when its principal, or a group it belongs to, holds a role at the store or a scope above it whose data
 * actions cover the request, App Configuration Data Reader to read and App Configuration Data Owner to write. The
 * refusal is Learn's {@code 403 Forbidden}, with no body. Access keys are not roles: an HMAC request is not checked.
 */
@QuarkusTest
@TestProfile(AppConfigDataRolesTest.Profile.class)
@DisplayName("App Configuration: parity-overrides.strict-data-roles checks the caller's data role")
class AppConfigDataRolesTest {

    public static class Profile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("floci-az.parity-overrides.strict-app-config-keys", "true",
                    "floci-az.parity-overrides.strict-data-roles", "true");
        }
    }

    private static final String SUB = "23110000-0000-4000-8000-000000000001";
    private static final String TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String RG = "/subscriptions/" + SUB + "/resourceGroups/roles-rg";
    private static final String ARM_API = "?api-version=2025-08-01-preview";
    private static final String KV_QUERY = "?api-version=2024-09-01";
    private static final String ASSIGNMENT_API = "?api-version=2022-04-01";
    private static final String DEFINITIONS = "/providers/Microsoft.Authorization/roleDefinitions/";
    private static final String DATA_READER = "516239f1-63e1-4d78-a4de-a74fb236a071";
    private static final String DATA_OWNER = "5ae67dd6-50cb-40e7-96ff-dc2bfa4b606b";
    private static final String OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";

    private String token;
    private String principal;

    @BeforeEach
    void reset() {
        given().post("/_floci/state/reset").then().statusCode(200);
        token = token();
        principal = objectId(token);
    }

    private static String store(String name) {
        return RG + "/providers/Microsoft.AppConfiguration/configurationStores/" + name;
    }

    private static List<Map<String, Object>> createStore(String name) {
        given().contentType("application/json").body("{\"location\": \"eastus\", \"sku\": {\"name\": \"standard\"}}")
                .put(store(name) + ARM_API).then().statusCode(201);
        return given().post(store(name) + "/listKeys" + ARM_API).then().statusCode(200)
                .extract().jsonPath().getList("value");
    }

    private static String token() {
        return given().formParam("grant_type", "client_credentials")
                .formParam("client_id", EntraStore.DEV_CLIENT_ID)
                .formParam("client_secret", EntraStore.DEV_CLIENT_SECRET)
                .formParam("scope", "https://appconfig.azure.com/.default")
                .when().post("/" + TENANT + "/oauth2/v2.0/token")
                .then().statusCode(200).extract().path("access_token");
    }

    /** The token's {@code oid}: the principal a role assignment names. */
    private static String objectId(String jwt) {
        String payload = new String(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]), StandardCharsets.UTF_8);
        return JsonPath.from(payload).getString("oid");
    }

    /** Assigns {@code role} to {@code principalId} at {@code scope}; answers the assignment's id. */
    private static String assign(String scope, String role, String principalId) {
        String id = scope + "/providers/Microsoft.Authorization/roleAssignments/" + UUID.randomUUID();
        given().contentType("application/json")
                .body("{\"properties\":{\"roleDefinitionId\":\"/subscriptions/" + SUB + DEFINITIONS + role
                        + "\",\"principalId\":\"" + principalId + "\"}}")
                .put(id + ASSIGNMENT_API).then().statusCode(201);
        return id;
    }

    private RequestSpecification bearer() {
        return given().auth().oauth2(token);
    }

    @Test
    void aTokenWhosePrincipalHoldsNoRoleIsForbiddenAndWritesNothing() throws Exception {
        List<Map<String, Object>> keys = createStore("none-store");
        String path = "/none-store-appconfig/kv/color" + KV_QUERY;
        bearer().get("/none-store-appconfig/kv" + KV_QUERY).then().statusCode(403).body(emptyString());
        bearer().contentType("application/json").body("{\"value\":\"blue\"}").put(path)
                .then().statusCode(403).body(emptyString());
        signed(keys.get(0), "GET", path).get(path).then().statusCode(404);
    }

    @Test
    void theDataReaderReadsButCannotWriteOrDelete() {
        createStore("reader-store");
        assign(store("reader-store"), DATA_READER, principal);
        String path = "/reader-store-appconfig/kv/color" + KV_QUERY;
        bearer().get("/reader-store-appconfig/kv" + KV_QUERY).then().statusCode(200);
        bearer().get("/reader-store-appconfig/labels" + KV_QUERY).then().statusCode(200);
        bearer().contentType("application/json").body("{\"value\":\"blue\"}").put(path).then().statusCode(403);
        bearer().delete(path).then().statusCode(403);
        bearer().put("/reader-store-appconfig/locks/color" + KV_QUERY).then().statusCode(403);
    }

    @Test
    void theDataOwnerOnTheResourceGroupWritesReadsLocksAndDeletes() {
        createStore("owner-store");
        assign(RG, DATA_OWNER, principal);
        String path = "/owner-store-appconfig/kv/color" + KV_QUERY;
        bearer().contentType("application/json").body("{\"value\":\"blue\"}").put(path).then().statusCode(200);
        bearer().get(path).then().statusCode(200).body("value", equalTo("blue"));
        bearer().put("/owner-store-appconfig/locks/color" + KV_QUERY).then().statusCode(200);
        bearer().delete("/owner-store-appconfig/locks/color" + KV_QUERY).then().statusCode(200);
        bearer().delete(path).then().statusCode(200);
    }

    @Test
    void removingTheAssignmentCutsThePrincipalOff() {
        createStore("revoke-store");
        String assignment = assign("/subscriptions/" + SUB, DATA_READER, principal);
        bearer().get("/revoke-store-appconfig/kv" + KV_QUERY).then().statusCode(200);

        given().delete(assignment + ASSIGNMENT_API).then().statusCode(anyOf(equalTo(200), equalTo(204)));

        bearer().get("/revoke-store-appconfig/kv" + KV_QUERY).then().statusCode(403);
    }

    @Test
    void aRoleOnAnotherStoreGrantsNothingHere() {
        createStore("this-store");
        createStore("that-store");
        assign(store("that-store"), DATA_OWNER, principal);
        bearer().get("/that-store-appconfig/kv" + KV_QUERY).then().statusCode(200);
        bearer().get("/this-store-appconfig/kv" + KV_QUERY).then().statusCode(403);
    }

    @Test
    void aControlPlaneOwnerHoldsNoDataAction() {
        createStore("arm-owner-store");
        assign(store("arm-owner-store"), OWNER, principal);
        bearer().get("/arm-owner-store-appconfig/kv" + KV_QUERY).then().statusCode(403);
    }

    @Test
    void aRoleOfAGroupThePrincipalBelongsToThroughANestedGroupCounts() {
        createStore("group-store");
        String outer = group("outer");
        String inner = group("inner");
        addMember(outer, inner);
        addMember(inner, principal);
        assign(store("group-store"), DATA_READER, outer);
        bearer().get("/group-store-appconfig/kv" + KV_QUERY).then().statusCode(200);

        given().delete("/v1.0/groups/" + inner + "/members/" + principal + "/$ref").then().statusCode(204);

        bearer().get("/group-store-appconfig/kv" + KV_QUERY).then().statusCode(403);
    }

    @Test
    void anAccessKeyIsNotARole() throws Exception {
        List<Map<String, Object>> keys = createStore("key-store");
        String path = "/key-store-appconfig/kv/color" + KV_QUERY;
        String body = "{\"value\":\"blue\"}";
        signed(keys.get(0), "PUT", path, body).contentType("application/json").body(body).put(path)
                .then().statusCode(200);
        signed(keys.get(2), "GET", path).get(path).then().statusCode(200);
    }

    private static String group(String name) {
        return given().contentType("application/json")
                .body("{\"displayName\":\"" + name + "\",\"mailEnabled\":false,\"mailNickname\":\"" + name
                        + "\",\"securityEnabled\":true}")
                .post("/v1.0/groups").then().statusCode(201).extract().path("id");
    }

    private static void addMember(String groupId, String memberId) {
        given().contentType("application/json")
                .body("{\"@odata.id\": \"https://graph.microsoft.com/v1.0/directoryObjects/" + memberId + "\"}")
                .post("/v1.0/groups/" + groupId + "/members/$ref").then().statusCode(204);
    }

    private static RequestSpecification signed(Map<String, Object> key, String method, String pathAndQuery)
            throws Exception {
        return signed(key, method, pathAndQuery, "");
    }

    /** Learn's signing: HMAC-SHA256 of {@code VERB\npath_and_query\nx-ms-date;host;x-ms-content-sha256}. */
    private static RequestSpecification signed(Map<String, Object> key, String method, String pathAndQuery,
                                               String body) throws Exception {
        String date = DateTimeFormatter.RFC_1123_DATE_TIME.format(ZonedDateTime.now(ZoneOffset.UTC));
        String host = "localhost:" + RestAssured.port;
        String hash = Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(body.getBytes(StandardCharsets.UTF_8)));
        String toSign = method + "\n" + pathAndQuery + "\n" + date + ";" + host + ";" + hash;
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(Base64.getDecoder().decode(String.valueOf(key.get("value"))), "HmacSHA256"));
        String signature = Base64.getEncoder().encodeToString(mac.doFinal(toSign.getBytes(StandardCharsets.UTF_8)));
        return given().header("x-ms-date", date).header("x-ms-content-sha256", hash)
                .header("Authorization", "HMAC-SHA256 Credential=" + key.get("id")
                        + "&SignedHeaders=x-ms-date;host;x-ms-content-sha256&Signature=" + signature);
    }
}
