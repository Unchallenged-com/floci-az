package io.floci.az.services.authorization;

import io.floci.az.services.entra.EntraStore;
import io.floci.az.services.entra.TokenIssuer;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.ValidatableResponse;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;

/**
 * {@code parity-overrides.strict-arm-roles}: an ARM request is served only when its caller, or a group it belongs to,
 * holds a role at the request's scope or above whose {@code Actions} minus {@code NotActions} cover the request's
 * operation. Otherwise it is Azure's {@code 403 AuthorizationFailed}, as recorded in 2024 and 2025. The principal named
 * by {@code services.authorization.bootstrap-owners} (the dev app's service principal here) acts as an Owner at the
 * tenant root, so that someone can make the first assignment.
 */
@QuarkusTest
@TestProfile(ArmRoleAssignmentsTest.Profile.class)
@DisplayName("ARM: parity-overrides.strict-arm-roles evaluates role assignments")
class ArmRoleAssignmentsTest {

    public static class Profile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("floci-az.parity-overrides.strict-arm-roles", "true",
                    "floci-az.services.authorization.bootstrap-owners", EntraStore.DEV_SP_OBJECT_ID);
        }
    }

    private static final String TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String SUB = "21910000-0000-4000-8000-000000000001";
    private static final String SUB_PATH = "/subscriptions/" + SUB;
    private static final String RG_API = "?api-version=2021-04-01";
    private static final String STORAGE_API = "?api-version=2023-05-01";
    private static final String IDENTITY_API = "?api-version=2023-01-31";
    private static final String ASSIGNMENT_API = "?api-version=2022-04-01";
    private static final String ASSIGNMENTS = "/providers/Microsoft.Authorization/roleAssignments/";
    private static final String DEFINITIONS = "/providers/Microsoft.Authorization/roleDefinitions/";
    private static final String OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
    private static final String CONTRIBUTOR = "b24988ac-6180-42a0-ab88-20f7382dd24c";
    private static final String READER = "acdd72a7-3385-48ef-bd42-f606fba81ae7";
    private static final String STORAGE_ACCOUNT_CONTRIBUTOR = "17d1049b-9a84-46fb-8f53-869881c3d3ab";

    private String admin;
    private String user;
    private String userName;
    private String userId;

    @BeforeEach
    void reset() {
        given().post("/_floci/state/reset").then().statusCode(200);
        admin = clientToken(EntraStore.DEV_CLIENT_ID);
        userName = "rbac-" + UUID.randomUUID().toString().substring(0, 8) + "@floci-az.local";
        user = userToken(userName);
        userId = TokenIssuer.deterministicGuid(userName);
    }

    private static String clientToken(String clientId) {
        return given().formParam("grant_type", "client_credentials").formParam("client_id", clientId)
                .formParam("client_secret", "any").formParam("scope", "https://management.azure.com/.default")
                .when().post("/" + TENANT + "/oauth2/v2.0/token")
                .then().statusCode(200).extract().path("access_token");
    }

    /** A delegated token of a user the directory does not hold: the permissive password grant names it. */
    private static String userToken(String upn) {
        return given().formParam("grant_type", "password").formParam("client_id", EntraStore.DEV_CLIENT_ID)
                .formParam("username", upn).formParam("password", "any")
                .formParam("scope", "https://management.azure.com/.default")
                .when().post("/" + TENANT + "/oauth2/v2.0/token")
                .then().statusCode(200).extract().path("access_token");
    }

    private static RequestSpecification as(String token) {
        return given().auth().oauth2(token).contentType("application/json");
    }

    private static String group(String name) {
        return SUB_PATH + "/resourceGroups/" + name;
    }

    private void createGroup(String name) {
        as(admin).body("{\"location\":\"eastus\"}").put(group(name) + RG_API)
                .then().statusCode(anyOf(equalTo(200), equalTo(201)));
    }

    /** Assigns {@code role} to {@code principalId} at {@code scope} as the bootstrap owner; answers the id. */
    private String assign(String scope, String role, String principalId) {
        String id = scope + ASSIGNMENTS + UUID.randomUUID();
        String definitionScope = scope.startsWith("/subscriptions/") ? SUB_PATH : "";
        as(admin).body("{\"properties\":{\"roleDefinitionId\":\"" + definitionScope + DEFINITIONS + role
                        + "\",\"principalId\":\"" + principalId + "\"}}")
                .put(id + ASSIGNMENT_API).then().statusCode(201);
        return id;
    }

    private ValidatableResponse refused(ValidatableResponse response, String action, String scope) {
        return response.statusCode(403)
                .header("x-ms-failure-cause", "gateway")
                .body("error.code", equalTo("AuthorizationFailed"))
                .body("error.message", equalTo("The client '" + userName + "' with object id '" + userId
                        + "' does not have authorization to perform action '" + action + "' over scope '" + scope
                        + "' or the scope is invalid. If access was recently granted, please refresh your"
                        + " credentials."));
    }

    @Test
    void aCallerWithNoRoleIsRefusedWithTheRecordedAnswerAndNothingIsWritten() {
        String path = SUB_PATH + "/resourcegroups/rbac-none-rg";
        refused(as(user).body("{\"location\":\"eastus\"}").put(path + RG_API).then(),
                "Microsoft.Resources/subscriptions/resourcegroups/write", path);
        as(admin).get(SUB_PATH + "/resourcegroups" + RG_API).then().statusCode(200)
                .body("value.name", not(hasItem("rbac-none-rg")));
    }

    @Test
    void aReaderReadsButCannotWriteOrListKeys() {
        createGroup("rbac-reader-rg");
        String account = group("rbac-reader-rg") + "/providers/Microsoft.Storage/storageAccounts/rbacreadersa";
        as(admin).body("{\"location\":\"eastus\",\"kind\":\"StorageV2\",\"sku\":{\"name\":\"Standard_LRS\"}}")
                .put(account + STORAGE_API).then().statusCode(anyOf(equalTo(200), equalTo(201), equalTo(202)));
        assign(group("rbac-reader-rg"), READER, userId);

        as(user).get(group("rbac-reader-rg") + RG_API).then().statusCode(200);
        as(user).get(account + STORAGE_API).then().statusCode(200);
        refused(as(user).body("{\"tags\":{\"a\":\"b\"}}").patch(group("rbac-reader-rg") + RG_API).then(),
                "Microsoft.Resources/subscriptions/resourceGroups/write", group("rbac-reader-rg"));
        refused(as(user).post(account + "/listKeys" + STORAGE_API).then(),
                "Microsoft.Storage/storageAccounts/listKeys/action", account);
        refused(as(user).delete(account + STORAGE_API).then(), "Microsoft.Storage/storageAccounts/delete",
                account);
    }

    @Test
    void aContributorManagesResourcesButCannotAssignRoles() {
        assign(SUB_PATH, CONTRIBUTOR, userId);
        as(user).body("{\"location\":\"eastus\"}").put(group("rbac-contrib-rg") + RG_API)
                .then().statusCode(anyOf(equalTo(200), equalTo(201)));
        String identity = group("rbac-contrib-rg")
                + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/rbac-contrib-id";
        as(user).body("{\"location\":\"eastus\"}").put(identity + IDENTITY_API)
                .then().statusCode(anyOf(equalTo(200), equalTo(201)));

        String assignment = group("rbac-contrib-rg") + ASSIGNMENTS + UUID.randomUUID();
        refused(as(user).body("{\"properties\":{\"roleDefinitionId\":\"" + SUB_PATH + DEFINITIONS + READER
                        + "\",\"principalId\":\"" + userId + "\"}}").put(assignment + ASSIGNMENT_API).then(),
                "Microsoft.Authorization/roleAssignments/write", assignment);
    }

    @Test
    void anOwnerOfAGroupAssignsRolesThereButNotOnTheSubscription() {
        createGroup("rbac-owner-rg");
        assign(group("rbac-owner-rg"), OWNER, userId);
        String other = TokenIssuer.deterministicGuid("rbac-other@floci-az.local");

        as(user).body("{\"properties\":{\"roleDefinitionId\":\"" + SUB_PATH + DEFINITIONS + READER
                        + "\",\"principalId\":\"" + other + "\"}}")
                .put(group("rbac-owner-rg") + ASSIGNMENTS + UUID.randomUUID() + ASSIGNMENT_API)
                .then().statusCode(201);
        String above = SUB_PATH + ASSIGNMENTS + UUID.randomUUID();
        refused(as(user).body("{\"properties\":{\"roleDefinitionId\":\"" + SUB_PATH + DEFINITIONS + READER
                        + "\",\"principalId\":\"" + other + "\"}}").put(above + ASSIGNMENT_API).then(),
                "Microsoft.Authorization/roleAssignments/write", above);
    }

    @Test
    void aServiceRoleAllowsItsOwnProviderOnly() {
        createGroup("rbac-svc-rg");
        assign(group("rbac-svc-rg"), STORAGE_ACCOUNT_CONTRIBUTOR, userId);
        String account = group("rbac-svc-rg") + "/providers/Microsoft.Storage/storageAccounts/rbacsvcsa";
        as(user).body("{\"location\":\"eastus\",\"kind\":\"StorageV2\",\"sku\":{\"name\":\"Standard_LRS\"}}")
                .put(account + STORAGE_API).then().statusCode(anyOf(equalTo(200), equalTo(201), equalTo(202)));
        as(user).post(account + "/listKeys" + STORAGE_API).then().statusCode(200);

        String identity = group("rbac-svc-rg")
                + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/rbac-svc-id";
        refused(as(user).body("{\"location\":\"eastus\"}").put(identity + IDENTITY_API).then(),
                "Microsoft.ManagedIdentity/userAssignedIdentities/write", identity);
    }

    @Test
    void removingTheAssignmentCutsTheCallerOff() {
        createGroup("rbac-revoke-rg");
        String assignment = assign(SUB_PATH, CONTRIBUTOR, userId);
        as(user).body("{\"tags\":{\"step\":\"1\"}}").patch(group("rbac-revoke-rg") + RG_API).then().statusCode(200);

        as(admin).delete(assignment + ASSIGNMENT_API).then().statusCode(anyOf(equalTo(200), equalTo(204)));

        refused(as(user).body("{\"tags\":{\"step\":\"2\"}}").patch(group("rbac-revoke-rg") + RG_API).then(),
                "Microsoft.Resources/subscriptions/resourceGroups/write", group("rbac-revoke-rg"));
    }

    @Test
    void aRoleAtTheTenantRootReachesEveryScopeBelow() {
        createGroup("rbac-root-rg");
        assign("", READER, userId);
        as(user).get(group("rbac-root-rg") + RG_API).then().statusCode(200);
        as(user).get(SUB_PATH + RG_API).then().statusCode(200);
    }

    @Test
    void aRoleOfAGroupTheCallerBelongsToCounts() {
        createGroup("rbac-group-rg");
        String readers = given().contentType("application/json")
                .body("{\"displayName\":\"rbac-readers\",\"mailEnabled\":false,\"mailNickname\":\"rbac-readers\","
                        + "\"securityEnabled\":true}")
                .post("/v1.0/groups").then().statusCode(201).extract().path("id");
        given().contentType("application/json")
                .body("{\"@odata.id\": \"https://graph.microsoft.com/v1.0/directoryObjects/" + userId + "\"}")
                .post("/v1.0/groups/" + readers + "/members/$ref").then().statusCode(204);
        assign(group("rbac-group-rg"), READER, readers);

        as(user).get(group("rbac-group-rg") + RG_API).then().statusCode(200);
    }

    @Test
    void aRequestWithoutATokenIsRefused() {
        given().contentType("application/json").body("{\"location\":\"eastus\"}")
                .put(group("rbac-anon-rg") + RG_API).then().statusCode(403)
                .body("error.code", equalTo("AuthorizationFailed"));
    }

    @Test
    void aListingIsAReadOfWhatItListsUnder() {
        createGroup("rbac-list-rg");
        assign(group("rbac-list-rg"), READER, userId);
        as(user).get(group("rbac-list-rg") + "/providers/Microsoft.Storage/storageAccounts" + STORAGE_API)
                .then().statusCode(200);
        refused(as(user).get(SUB_PATH + "/resourcegroups" + RG_API).then(),
                "Microsoft.Resources/subscriptions/resourcegroups/read", SUB_PATH);
    }

    @Test
    void theTenantAndSubscriptionEnumerationsNeedNoRole() {
        as(user).get("/subscriptions" + RG_API).then().statusCode(200);
        as(user).get("/tenants" + RG_API).then().statusCode(200);
    }
}
