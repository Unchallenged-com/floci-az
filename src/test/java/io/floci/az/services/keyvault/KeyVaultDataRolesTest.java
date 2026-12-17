package io.floci.az.services.keyvault;

import io.floci.az.services.entra.EntraStore;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.path.json.JsonPath;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.equalTo;

/**
 * {@code parity-overrides.strict-data-roles} on the Key Vault data plane, with {@code strict-tokens} verifying the
 * token first. A vault with {@code enableRbacAuthorization} checks the caller's role assignments at the secret, key
 * or certificate, the vault or a scope above, and refuses with the recorded {@code ForbiddenByRbac} answer; any
 * other vault checks its access policies and refuses with the recorded access policy answer.
 */
@QuarkusTest
@TestProfile(KeyVaultDataRolesTest.Profile.class)
@DisplayName("Key Vault: parity-overrides.strict-data-roles checks roles and access policies")
class KeyVaultDataRolesTest {

    public static class Profile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("floci-az.parity-overrides.strict-tokens", "true",
                    "floci-az.parity-overrides.strict-data-roles", "true");
        }
    }

    private static final String SUB = "23600000-0000-4000-8000-000000000001";
    private static final String TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String RG = "/subscriptions/" + SUB + "/resourceGroups/kv-roles-rg";
    private static final String ARM_API = "?api-version=2026-02-01";
    private static final String KV_API = "?api-version=7.6";
    private static final String ASSIGNMENT_API = "?api-version=2022-04-01";
    private static final String DEFINITIONS = "/providers/Microsoft.Authorization/roleDefinitions/";
    private static final String OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
    private static final String SECRETS_USER = "4633458b-17de-408a-b874-0445c86b69e6";
    private static final String SECRETS_OFFICER = "b86a8fe4-44ce-4948-aee5-eccb2c155cd7";
    private static final String KV_READER = "21090545-7ca7-4776-b22c-e363652d74d2";
    private static final String CRYPTO_OFFICER = "14b46e9e-c2b7-41b4-b07b-48a6ebf60603";
    private static final String CRYPTO_USER = "12338af0-0e69-4776-bea7-57ae8d297424";
    private static final String CERTIFICATES_OFFICER = "a4417e6f-fecd-4de8-b567-7b0420556985";
    private static final String HELP = "For help resolving this issue, please see https://go.microsoft.com/fwlink/?linkid=2125287";

    private String armToken;
    private String vaultToken;
    private String principal;
    private String appId;
    private String issuer;

    @BeforeEach
    void reset() {
        given().post("/_floci/state/reset").then().statusCode(200);
        armToken = token("https://management.azure.com");
        vaultToken = token("https://vault.azure.net");
        JsonPath claims = claims(vaultToken);
        principal = claims.getString("oid");
        appId = claims.getString("appid") != null ? claims.getString("appid") : claims.getString("azp");
        issuer = claims.getString("iss");
    }

    private static String token(String resource) {
        return given().formParam("grant_type", "client_credentials")
                .formParam("client_id", EntraStore.DEV_CLIENT_ID)
                .formParam("client_secret", EntraStore.DEV_CLIENT_SECRET)
                .formParam("scope", resource + "/.default")
                .when().post("/" + TENANT + "/oauth2/v2.0/token")
                .then().statusCode(200).extract().path("access_token");
    }

    private static JsonPath claims(String jwt) {
        return JsonPath.from(new String(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]), StandardCharsets.UTF_8));
    }

    private static String vault(String name) {
        return RG + "/providers/Microsoft.KeyVault/vaults/" + name;
    }

    private RequestSpecification arm() {
        return given().auth().oauth2(armToken).contentType("application/json");
    }

    private RequestSpecification data() {
        return given().auth().oauth2(vaultToken).contentType("application/json");
    }

    /** A vault in eastus; {@code rbac} null leaves {@code enableRbacAuthorization} out of the request. */
    private void createVault(String name, Boolean rbac, String accessPolicies) {
        createVault(name, rbac, accessPolicies, ARM_API);
    }

    private void createVault(String name, Boolean rbac, String accessPolicies, String apiVersion) {
        String setting = rbac == null ? "" : "\"enableRbacAuthorization\": " + rbac + ", ";
        arm().body("{\"location\": \"eastus\", \"properties\": {\"tenantId\": \"" + TENANT + "\", " + setting
                        + "\"sku\": {\"family\": \"A\", \"name\": \"standard\"}, \"accessPolicies\": " + accessPolicies
                        + "}}")
                .put(vault(name) + apiVersion).then().statusCode(anyOf(equalTo(200), equalTo(201)));
    }

    private String assign(String scope, String role, String principalId) {
        String id = scope + "/providers/Microsoft.Authorization/roleAssignments/" + UUID.randomUUID();
        arm().body("{\"properties\":{\"roleDefinitionId\":\"/subscriptions/" + SUB + DEFINITIONS + role
                        + "\",\"principalId\":\"" + principalId + "\"}}")
                .put(id + ASSIGNMENT_API).then().statusCode(201);
        return id;
    }

    private void unassign(String assignment) {
        arm().delete(assignment + ASSIGNMENT_API).then().statusCode(anyOf(equalTo(200), equalTo(204)));
    }

    private static String policy(String objectId, String applicationId, String permissions) {
        String app = applicationId == null ? "" : "\"applicationId\": \"" + applicationId + "\", ";
        return "{\"tenantId\": \"" + TENANT + "\", \"objectId\": \"" + objectId + "\", " + app
                + "\"permissions\": " + permissions + "}";
    }

    private String rbacMessage(String action, String resource, String vaultName) {
        return "Caller is not authorized to perform action on resource.\r\n"
                + "If role assignments, deny assignments or role definitions were changed recently, please observe"
                + " propagation time.\r\n"
                + "Caller: appid=" + appId + ";oid=" + principal + ";iss=" + issuer + "\r\n"
                + "Action: '" + action + "'\r\n"
                + "Resource: '" + resource + "'\r\n"
                + "Assignment: (not found)\r\n"
                + "DenyAssignmentId: null\r\n"
                + "DecisionReason: null \r\n"
                + "Vault: " + vaultName + ";location=eastus\r\n";
    }

    private String policyMessage(String permission, String vaultName) {
        return "The user, group or application 'appid=" + appId + ";oid=" + principal + ";iss=" + issuer
                + "' does not have " + permission + " permission on key vault '" + vaultName + ";location=eastus'. "
                + HELP;
    }

    private static String lower(String id) {
        return id.toLowerCase(Locale.ROOT);
    }

    @Test
    void anRbacVaultRefusesACallerWithoutARoleAsAzureDoes() {
        createVault("RolesVault", true, "[]");
        data().get("/RolesVault-keyvault/secrets/db-password" + KV_API)
                .then().statusCode(403)
                .body("error.code", equalTo("Forbidden"))
                .body("error.innererror.code", equalTo("ForbiddenByRbac"))
                .body("error.message", equalTo(rbacMessage("Microsoft.KeyVault/vaults/secrets/getSecret/action",
                        lower(vault("RolesVault")) + "/secrets/db-password", "RolesVault")));
        data().get("/RolesVault-keyvault/secrets" + KV_API)
                .then().statusCode(403)
                .body("error.message", equalTo(rbacMessage("Microsoft.KeyVault/vaults/secrets/readMetadata/action",
                        lower(vault("RolesVault")), "RolesVault")));
    }

    @Test
    void aRefusedWriteStoresNothing() {
        createVault("refused-vault", true, "[]");
        data().body("{\"value\": \"leaked\"}").put("/refused-vault-keyvault/secrets/s" + KV_API)
                .then().statusCode(403);
        assign(vault("refused-vault"), SECRETS_OFFICER, principal);
        data().get("/refused-vault-keyvault/secrets/s" + KV_API).then().statusCode(404);
    }

    @Test
    void theSecretsUserReadsValuesButCannotSetOrDelete() {
        createVault("user-vault", true, "[]");
        String officer = assign(vault("user-vault"), SECRETS_OFFICER, principal);
        data().body("{\"value\": \"s3cret\"}").put("/user-vault-keyvault/secrets/s" + KV_API).then().statusCode(200);
        unassign(officer);
        assign(vault("user-vault"), SECRETS_USER, principal);

        data().get("/user-vault-keyvault/secrets/s" + KV_API).then().statusCode(200).body("value", equalTo("s3cret"));
        data().get("/user-vault-keyvault/secrets" + KV_API).then().statusCode(200);
        data().body("{\"value\": \"other\"}").put("/user-vault-keyvault/secrets/s" + KV_API)
                .then().statusCode(403).body("error.message", equalTo(rbacMessage(
                        "Microsoft.KeyVault/vaults/secrets/setSecret/action",
                        lower(vault("user-vault")) + "/secrets/s", "user-vault")));
        data().delete("/user-vault-keyvault/secrets/s" + KV_API).then().statusCode(403);
    }

    @Test
    void theKeyVaultReaderListsButCannotReadAValue() {
        createVault("reader-vault", true, "[]");
        assign(RG, KV_READER, principal);
        data().get("/reader-vault-keyvault/secrets" + KV_API).then().statusCode(200);
        data().get("/reader-vault-keyvault/keys" + KV_API).then().statusCode(200);
        data().get("/reader-vault-keyvault/secrets/s" + KV_API).then().statusCode(403);
    }

    @Test
    void theSecretsOfficerOnTheResourceGroupSetsReadsAndDeletes() {
        createVault("officer-vault", true, "[]");
        assign(RG, SECRETS_OFFICER, principal);
        data().body("{\"value\": \"v\"}").put("/officer-vault-keyvault/secrets/s" + KV_API).then().statusCode(200);
        data().get("/officer-vault-keyvault/secrets/s" + KV_API).then().statusCode(200);
        data().delete("/officer-vault-keyvault/secrets/s" + KV_API).then().statusCode(200);
    }

    @Test
    void aRoleOnOneSecretReadsThatSecretOnly() {
        createVault("item-vault", true, "[]");
        String officer = assign(vault("item-vault"), SECRETS_OFFICER, principal);
        data().body("{\"value\": \"a\"}").put("/item-vault-keyvault/secrets/granted" + KV_API).then().statusCode(200);
        data().body("{\"value\": \"b\"}").put("/item-vault-keyvault/secrets/other" + KV_API).then().statusCode(200);
        unassign(officer);
        assign(vault("item-vault") + "/secrets/granted", SECRETS_USER, principal);

        data().get("/item-vault-keyvault/secrets/granted" + KV_API).then().statusCode(200);
        data().get("/item-vault-keyvault/secrets/other" + KV_API).then().statusCode(403);
    }

    @Test
    void cryptoRolesSplitKeyManagementFromKeyUse() {
        createVault("crypto-vault", true, "[]");
        String officer = assign(vault("crypto-vault"), CRYPTO_OFFICER, principal);
        data().body("{\"kty\": \"RSA\", \"key_size\": 2048}").post("/crypto-vault-keyvault/keys/k/create" + KV_API)
                .then().statusCode(200);
        unassign(officer);
        assign(vault("crypto-vault"), CRYPTO_USER, principal);

        data().get("/crypto-vault-keyvault/keys/k" + KV_API).then().statusCode(200);
        data().body("{\"alg\": \"RSA-OAEP\", \"value\": \"aGVsbG8\"}").post("/crypto-vault-keyvault/keys/k/encrypt" + KV_API)
                .then().statusCode(200);
        data().body("{\"kty\": \"RSA\"}").post("/crypto-vault-keyvault/keys/k2/create" + KV_API)
                .then().statusCode(403).body("error.message", equalTo(rbacMessage(
                        "Microsoft.KeyVault/vaults/keys/create/action",
                        lower(vault("crypto-vault")) + "/keys/k2", "crypto-vault")));
        data().delete("/crypto-vault-keyvault/keys/k" + KV_API).then().statusCode(403);
    }

    @Test
    void theCertificatesOfficerManagesCertificatesButNoSecretValue() {
        createVault("cert-vault", true, "[]");
        assign(vault("cert-vault"), CERTIFICATES_OFFICER, principal);
        data().get("/cert-vault-keyvault/certificates" + KV_API).then().statusCode(200);
        data().get("/cert-vault-keyvault/secrets/s" + KV_API).then().statusCode(403);
    }

    @Test
    void aControlPlaneOwnerHoldsNoDataAction() {
        createVault("owner-vault", true, "[]");
        assign(vault("owner-vault"), OWNER, principal);
        data().get("/owner-vault-keyvault/secrets" + KV_API).then().statusCode(403);
    }

    @Test
    void removingTheAssignmentCutsThePrincipalOff() {
        createVault("revoke-vault", true, "[]");
        String assignment = assign("/subscriptions/" + SUB, SECRETS_OFFICER, principal);
        data().get("/revoke-vault-keyvault/secrets" + KV_API).then().statusCode(200);
        unassign(assignment);
        data().get("/revoke-vault-keyvault/secrets" + KV_API).then().statusCode(403);
    }

    @Test
    void anRbacVaultIgnoresItsAccessPolicies() {
        createVault("ignored-policies", true,
                "[" + policy(principal, null, "{\"secrets\": [\"all\"]}") + "]");
        data().get("/ignored-policies-keyvault/secrets" + KV_API)
                .then().statusCode(403).body("error.innererror.code", equalTo("ForbiddenByRbac"));
    }

    @Test
    void aVaultCreatedFromApiVersion20260201WithoutTheSettingIsCheckedByRole() {
        createVault("DefaultVault", null, "[" + policy(principal, null, "{\"secrets\": [\"all\"]}") + "]");
        data().get("/DefaultVault-keyvault/secrets" + KV_API)
                .then().statusCode(403)
                .body("error.innererror.code", equalTo("ForbiddenByRbac"));
        assign(vault("DefaultVault"), SECRETS_USER, principal);
        data().get("/DefaultVault-keyvault/secrets" + KV_API).then().statusCode(200);
    }

    @Test
    void aVaultWithoutRbacAuthorizationRefusesACallerWithoutAnAccessPolicy() {
        createVault("PolicyVault", null, "[]", "?api-version=2025-05-01");
        data().get("/PolicyVault-keyvault/secrets/s" + KV_API)
                .then().statusCode(403)
                .body("error.code", equalTo("Forbidden"))
                .body("error.innererror.code", equalTo("AccessDenied"))
                .body("error.message", equalTo(policyMessage("secrets get", "PolicyVault")));
        createVault("false-vault", false, "[]");
        data().get("/false-vault-keyvault/keys" + KV_API)
                .then().statusCode(403).body("error.message", equalTo(policyMessage("keys list", "false-vault")));
    }

    @Test
    void anAccessPolicyGrantsItsPermissionsOnlyAndRolesDoNotCount() {
        createVault("granted-vault", false,
                "[" + policy(principal, null, "{\"secrets\": [\"Get\", \"list\", \"set\"]}") + "]");
        assign(vault("granted-vault"), SECRETS_OFFICER, principal);
        data().body("{\"value\": \"v\"}").put("/granted-vault-keyvault/secrets/s" + KV_API).then().statusCode(200);
        data().get("/granted-vault-keyvault/secrets/s" + KV_API).then().statusCode(200);
        data().get("/granted-vault-keyvault/secrets" + KV_API).then().statusCode(200);
        data().delete("/granted-vault-keyvault/secrets/s" + KV_API)
                .then().statusCode(403).body("error.message", equalTo(policyMessage("secrets delete", "granted-vault")));
        data().get("/granted-vault-keyvault/keys" + KV_API).then().statusCode(403);
    }

    @Test
    void allGrantsEveryPermissionOfItsKind() {
        createVault("all-vault", false, "[" + policy(principal, null, "{\"keys\": [\"all\"]}") + "]");
        data().body("{\"kty\": \"RSA\"}").post("/all-vault-keyvault/keys/k/create" + KV_API).then().statusCode(200);
        data().delete("/all-vault-keyvault/keys/k" + KV_API).then().statusCode(200);
        data().get("/all-vault-keyvault/secrets" + KV_API).then().statusCode(403);
    }

    @Test
    void anAccessPolicyOfAGroupThePrincipalBelongsToCounts() {
        String group = given().contentType("application/json")
                .body("{\"displayName\":\"kv-readers\",\"mailEnabled\":false,\"mailNickname\":\"kv-readers\","
                        + "\"securityEnabled\":true}")
                .post("/v1.0/groups").then().statusCode(201).extract().path("id");
        given().contentType("application/json")
                .body("{\"@odata.id\": \"https://graph.microsoft.com/v1.0/directoryObjects/" + principal + "\"}")
                .post("/v1.0/groups/" + group + "/members/$ref").then().statusCode(204);
        createVault("group-vault", false, "[" + policy(group, null, "{\"secrets\": [\"list\"]}") + "]");
        data().get("/group-vault-keyvault/secrets" + KV_API).then().statusCode(200);
    }

    @Test
    void aCompoundAccessPolicyAppliesOnlyThroughItsApplication() {
        createVault("compound-vault", false, "[" + policy(principal, "99999999-0000-0000-0000-000000000009",
                "{\"secrets\": [\"list\"]}") + "]");
        data().get("/compound-vault-keyvault/secrets" + KV_API).then().statusCode(403);
        createVault("own-app-vault", false, "[" + policy(principal, appId, "{\"secrets\": [\"list\"]}") + "]");
        data().get("/own-app-vault-keyvault/secrets" + KV_API).then().statusCode(200);
    }

    @Test
    void removingTheAccessPolicyCutsThePrincipalOff() {
        String entry = policy(principal, null, "{\"secrets\": [\"list\"]}");
        createVault("removed-vault", false, "[" + entry + "]");
        data().get("/removed-vault-keyvault/secrets" + KV_API).then().statusCode(200);
        arm().body("{\"properties\": {\"accessPolicies\": [" + entry + "]}}")
                .put(vault("removed-vault") + "/accessPolicies/remove" + ARM_API).then().statusCode(200);
        data().get("/removed-vault-keyvault/secrets" + KV_API).then().statusCode(403);
    }
}
