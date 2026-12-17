package io.floci.az.services;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.path.json.JsonPath;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;

/**
 * {@code parity-overrides.strict-data-roles} on the Data Lake endpoint ({@code dfs}) of a hierarchical namespace
 * account: each operation needs the data action of the Blob operation it matches, a rename
 * {@code blobs/move/action}, an ACL or permissions change {@code blobs/modifyPermissions/action} and an owner or group
 * change {@code blobs/manageOwnership/action} (Learn's "Actions and attributes for Azure role assignment conditions
 * for Azure Storage"); on such an account {@code blobs/runAsSuperUser/action} allows every data operation. Filesystem
 * operations are the container's control-plane actions. The refusal is {@code 403 AuthorizationPermissionMismatch}.
 */
@QuarkusTest
@TestProfile(StorageDataRolesTest.Profile.class)
@DisplayName("Storage: parity-overrides.strict-data-roles checks a Bearer caller's role on the Data Lake endpoint")
class StorageDataLakeRolesTest {

    private static final String SUB = "23930000-0000-4000-8000-000000000001";
    private static final String RG = "/subscriptions/" + SUB + "/resourceGroups/datalake-roles-rg";
    private static final String ARM_API = "?api-version=2023-05-01";
    private static final String ASSIGNMENT_API = "?api-version=2022-04-01";
    private static final String DEFINITIONS = "/providers/Microsoft.Authorization/roleDefinitions/";
    private static final String TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String VERSION = "2023-11-03";
    private static final String MISMATCH = "AuthorizationPermissionMismatch";
    private static final String BLOB_READER = "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1";
    private static final String BLOB_CONTRIBUTOR = "ba92f5b4-2d11-453d-a403-e96b0029c9fe";
    private static final String BLOB_OWNER = "b7e6dc6d-f1e8-4753-8033-0f276bb0955b";
    private static final String ACTIONS_OPERATOR = "4bad4d9e-2a13-4888-94bb-c8432f6f3040";

    private String adminToken;
    private String admin;
    private String callerToken;
    private String caller;

    @BeforeEach
    void reset() {
        given().post("/_floci/state/reset").then().statusCode(200);
        adminToken = token(UUID.randomUUID().toString());
        admin = oid(adminToken);
        callerToken = token(UUID.randomUUID().toString());
        caller = oid(callerToken);
    }

    /** A client-credentials token for storage of the app {@code clientId}, whose principal no other test shares. */
    static String token(String clientId) {
        return given().formParam("grant_type", "client_credentials").formParam("client_id", clientId)
                .formParam("client_secret", "unused").formParam("scope", "https://storage.azure.com/.default")
                .when().post("/" + TENANT + "/oauth2/v2.0/token")
                .then().statusCode(200).extract().path("access_token");
    }

    static String oid(String jwt) {
        return JsonPath.from(new String(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]), StandardCharsets.UTF_8))
                .getString("oid");
    }

    private static String account(String name) {
        return RG + "/providers/Microsoft.Storage/storageAccounts/" + name;
    }

    private static String container(String account, String name) {
        return account(account) + "/blobServices/default/containers/" + name;
    }

    private static void createAccount(String name, boolean hierarchical) {
        given().contentType("application/json")
                .body("{\"location\": \"eastus\", \"kind\": \"StorageV2\", \"sku\": {\"name\": \"Standard_LRS\"},"
                        + " \"properties\": {\"isHnsEnabled\": " + hierarchical + "}}")
                .put(account(name) + ARM_API).then().statusCode(anyOf(equalTo(200), equalTo(201), equalTo(202)));
    }

    private static String assign(String scope, String role, String principal) {
        String id = scope + "/providers/Microsoft.Authorization/roleAssignments/" + UUID.randomUUID();
        given().contentType("application/json")
                .body("{\"properties\":{\"roleDefinitionId\":\"/subscriptions/" + SUB + DEFINITIONS + role
                        + "\",\"principalId\":\"" + principal + "\"}}")
                .put(id + ASSIGNMENT_API).then().statusCode(201);
        return id;
    }

    private static RequestSpecification dfs(String token, String account) {
        return given().auth().oauth2(token).header("x-ms-version", VERSION)
                .header("Host", account + ".dfs.core.windows.net");
    }

    /** An HNS account whose filesystem {@code fs} holds {@code dir/file.txt} ("hello"), written by the admin. */
    private void seed(String account) {
        createAccount(account, true);
        assign(account(account), BLOB_OWNER, admin);
        dfs(adminToken, account).put("/fs?resource=filesystem").then().statusCode(201);
        dfs(adminToken, account).put("/fs/dir?resource=directory").then().statusCode(201);
        dfs(adminToken, account).put("/fs/dir/file.txt?resource=file").then().statusCode(201);
        dfs(adminToken, account).body("hello").patch("/fs/dir/file.txt?action=append&position=0")
                .then().statusCode(202);
        dfs(adminToken, account).patch("/fs/dir/file.txt?action=flush&position=5").then().statusCode(200);
    }

    @Test
    void aDataLakeCallerWithoutARoleIsRefusedAndWritesNothing() {
        seed("dlnone");
        dfs(callerToken, "dlnone").put("/other?resource=filesystem").then().statusCode(403)
                .header("x-ms-error-code", MISMATCH).body("error.code", equalTo(MISMATCH));
        // The Data Lake SDKs create a filesystem with Create Container, sent to the Data Lake host.
        dfs(callerToken, "dlnone").put("/other?restype=container").then().statusCode(403)
                .header("x-ms-error-code", MISMATCH);
        dfs(callerToken, "dlnone").put("/fs/dir/new.txt?resource=file").then().statusCode(403)
                .header("x-ms-error-code", MISMATCH);
        dfs(callerToken, "dlnone").get("/fs/dir/file.txt").then().statusCode(403);
        dfs(callerToken, "dlnone").get("/fs?resource=filesystem&recursive=true").then().statusCode(403);
        dfs(callerToken, "dlnone").head("/fs/dir/file.txt?action=getStatus").then().statusCode(403);
        dfs(adminToken, "dlnone").get("/fs?resource=filesystem&recursive=true").then().statusCode(200)
                .body(containsString("dir/file.txt")).body(not(containsString("new.txt")));
        dfs(adminToken, "dlnone").head("/other?resource=filesystem").then().statusCode(404);
    }

    @Test
    void theBlobDataReaderReadsAndListsButWritesNothing() {
        seed("dlreader");
        assign(container("dlreader", "fs"), BLOB_READER, caller);
        dfs(callerToken, "dlreader").get("/fs/dir/file.txt").then().statusCode(200).body(equalTo("hello"));
        dfs(callerToken, "dlreader").get("/fs?resource=filesystem&recursive=true").then().statusCode(200);
        dfs(callerToken, "dlreader").head("/fs/dir/file.txt?action=getAccessControl").then().statusCode(200);
        dfs(callerToken, "dlreader").head("/fs?resource=filesystem").then().statusCode(200);

        dfs(callerToken, "dlreader").put("/fs/dir/new.txt?resource=file").then().statusCode(403)
                .header("x-ms-error-code", MISMATCH);
        dfs(callerToken, "dlreader").body("x").patch("/fs/dir/file.txt?action=append&position=5")
                .then().statusCode(403);
        dfs(callerToken, "dlreader").header("x-ms-properties", "a=Yg==")
                .put("/fs/dir/file.txt?action=setProperties").then().statusCode(403);
        dfs(callerToken, "dlreader").delete("/fs/dir/file.txt").then().statusCode(403);
        dfs(callerToken, "dlreader").header("x-ms-rename-source", "/fs/dir/file.txt")
                .put("/fs/dir/moved.txt").then().statusCode(403);
        dfs(callerToken, "dlreader").delete("/fs?resource=filesystem").then().statusCode(403);
        dfs(adminToken, "dlreader").get("/fs/dir/file.txt").then().statusCode(200).body(equalTo("hello"));
    }

    @Test
    void theBlobDataContributorWritesRenamesAndDeletesButSetsNoAclNorOwner() {
        seed("dlcontrib");
        assign(container("dlcontrib", "fs"), BLOB_CONTRIBUTOR, caller);
        dfs(callerToken, "dlcontrib").put("/fs/dir/new.txt?resource=file").then().statusCode(201);
        dfs(callerToken, "dlcontrib").body("abc").patch("/fs/dir/new.txt?action=append&position=0")
                .then().statusCode(202);
        dfs(callerToken, "dlcontrib").patch("/fs/dir/new.txt?action=flush&position=3").then().statusCode(200);
        dfs(callerToken, "dlcontrib").header("x-ms-rename-source", "/fs/dir/new.txt")
                .put("/fs/dir/renamed.txt").then().statusCode(201);
        dfs(callerToken, "dlcontrib").get("/fs/dir/renamed.txt").then().statusCode(200).body(equalTo("abc"));
        dfs(callerToken, "dlcontrib").delete("/fs/dir/renamed.txt").then().statusCode(202);

        dfs(callerToken, "dlcontrib").header("x-ms-acl", "user::rwx,group::r-x,other::rwx")
                .patch("/fs/dir/file.txt?action=setAccessControl").then().statusCode(403)
                .header("x-ms-error-code", MISMATCH);
        dfs(callerToken, "dlcontrib").header("x-ms-permissions", "0777")
                .patch("/fs/dir/file.txt?action=setAccessControl").then().statusCode(403);
        dfs(callerToken, "dlcontrib").header("x-ms-owner", caller)
                .patch("/fs/dir/file.txt?action=setAccessControl").then().statusCode(403);
        dfs(adminToken, "dlcontrib").head("/fs/dir/file.txt?action=getAccessControl").then().statusCode(200)
                .header("x-ms-acl", equalTo("user::rw-,group::r--,other::---"));
    }

    @Test
    void theBlobDataOwnerSetsAclsAndOwners() {
        seed("dlowner");
        assign(container("dlowner", "fs"), BLOB_OWNER, caller);
        dfs(callerToken, "dlowner").header("x-ms-acl", "user::rwx,group::r-x,other::r--")
                .patch("/fs/dir/file.txt?action=setAccessControl").then().statusCode(200);
        dfs(callerToken, "dlowner").header("x-ms-owner", caller)
                .patch("/fs/dir/file.txt?action=setAccessControl").then().statusCode(200);
        dfs(callerToken, "dlowner").head("/fs/dir/file.txt?action=getAccessControl").then().statusCode(200)
                .header("x-ms-owner", caller).header("x-ms-acl", equalTo("user::rwx,group::r-x,other::r--"));
    }

    @Test
    void runAsSuperUserAllowsEveryDataOperationOnAHierarchicalAccountOnly() {
        // The Storage Actions Blob Data Operator holds runAsSuperUser, but neither move nor the permission actions.
        seed("dlsuper");
        assign(container("dlsuper", "fs"), ACTIONS_OPERATOR, caller);
        dfs(callerToken, "dlsuper").header("x-ms-rename-source", "/fs/dir/file.txt")
                .put("/fs/dir/moved.txt").then().statusCode(201);
        dfs(callerToken, "dlsuper").header("x-ms-owner", caller)
                .patch("/fs/dir/moved.txt?action=setAccessControl").then().statusCode(200);

        createAccount("flatsuper", false);
        assign(account("flatsuper"), BLOB_OWNER, admin);
        given().auth().oauth2(adminToken).header("x-ms-version", VERSION).put("/flatsuper/c?restype=container")
                .then().statusCode(201);
        assign(container("flatsuper", "c"), ACTIONS_OPERATOR, caller);
        given().auth().oauth2(callerToken).header("x-ms-version", VERSION).header("x-ms-blob-type", "BlockBlob")
                .body("x").put("/flatsuper/c/b").then().statusCode(201);
        // Find Blobs by Tags takes blobs/filter/action, which the role lacks; runAsSuperUser does not stand for it.
        given().auth().oauth2(callerToken).header("x-ms-version", VERSION)
                .get("/flatsuper/c?restype=container&comp=blobs&where=%22a%22%3D%27b%27")
                .then().statusCode(403).header("x-ms-error-code", MISMATCH);
    }

    @Test
    void theRenameSourceNeedsMoveInItsOwnFilesystem() {
        seed("dlmove");
        dfs(adminToken, "dlmove").put("/dest?resource=filesystem").then().statusCode(201);
        assign(container("dlmove", "dest"), BLOB_CONTRIBUTOR, caller);
        dfs(callerToken, "dlmove").header("x-ms-rename-source", "/fs/dir/file.txt")
                .put("/dest/file.txt").then().statusCode(403).header("x-ms-error-code", MISMATCH);
        assign(container("dlmove", "fs"), BLOB_CONTRIBUTOR, caller);
        dfs(callerToken, "dlmove").header("x-ms-rename-source", "/fs/dir/file.txt")
                .put("/dest/file.txt").then().statusCode(201);
    }

    @Test
    void filesystemOperationsTakeTheContainersControlPlaneActions() {
        createAccount("dlfs", true);
        assign(account("dlfs"), BLOB_READER, caller);
        dfs(callerToken, "dlfs").put("/fs?resource=filesystem").then().statusCode(403)
                .header("x-ms-error-code", MISMATCH);
        assign(account("dlfs"), BLOB_CONTRIBUTOR, caller);
        dfs(callerToken, "dlfs").put("/fs?resource=filesystem").then().statusCode(201);
        dfs(callerToken, "dlfs").header("x-ms-properties", "a=Yg==").header("X-Http-Method-Override", "PATCH")
                .put("/fs?resource=filesystem").then().statusCode(200);
        dfs(callerToken, "dlfs").delete("/fs?resource=filesystem").then().statusCode(202);
    }
}
