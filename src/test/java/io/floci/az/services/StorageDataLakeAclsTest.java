package io.floci.az.services;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

import static io.floci.az.testing.StorageSigning.accountSas;
import static io.floci.az.testing.StorageSigning.hmac;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.nullValue;

/**
 * POSIX ACLs on a hierarchical namespace account under {@code parity-overrides.strict-data-roles}: a request the
 * caller's roles do not allow is checked against the ACLs of the paths it touches (Learn's "Access control model in
 * Azure Data Lake Storage", "How permissions are evaluated"), as Learn's "Access control lists (ACLs) in Azure Data
 * Lake Storage" evaluates them: the owning user, named users through the mask, the owning group and named groups
 * through the mask, then other; execute on every directory above the path; the permissions of its common scenarios
 * table. The principal that creates a path owns it, and a new path's owning group is its parent's.
 */
@QuarkusTest
@TestProfile(StorageDataRolesTest.Profile.class)
@DisplayName("Storage: POSIX ACLs grant what roles do not on a hierarchical namespace account")
class StorageDataLakeAclsTest {

    private static final String SUB = "23930000-0000-4000-8000-000000000002";
    private static final String RG = "/subscriptions/" + SUB + "/resourceGroups/datalake-acls-rg";
    private static final String ARM_API = "?api-version=2023-05-01";
    private static final String ASSIGNMENT_API = "?api-version=2022-04-01";
    private static final String DEFINITIONS = "/providers/Microsoft.Authorization/roleDefinitions/";
    private static final String OTHER_TENANT = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    private static final String VERSION = "2023-11-03";
    private static final String MISMATCH = "AuthorizationPermissionMismatch";
    private static final String BLOB_READER = "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1";
    private static final String BLOB_CONTRIBUTOR = "ba92f5b4-2d11-453d-a403-e96b0029c9fe";
    private static final String BLOB_OWNER = "b7e6dc6d-f1e8-4753-8033-0f276bb0955b";
    private static final String TRAVERSE = "user::rwx,group::r-x,other::---,mask::rwx,user:%s:--x";

    private String adminToken;
    private String admin;
    private String callerToken;
    private String caller;

    @BeforeEach
    void reset() {
        given().post("/_floci/state/reset").then().statusCode(200);
        adminToken = StorageDataLakeRolesTest.token(UUID.randomUUID().toString());
        admin = StorageDataLakeRolesTest.oid(adminToken);
        String appId = given().contentType("application/json").body("{\"displayName\": \"lake-reader\"}")
                .post("/v1.0/applications").then().statusCode(201).extract().path("appId");
        callerToken = StorageDataLakeRolesTest.token(appId);
        caller = StorageDataLakeRolesTest.oid(callerToken);
    }

    private static String account(String name) {
        return RG + "/providers/Microsoft.Storage/storageAccounts/" + name;
    }

    private static String container(String account, String name) {
        return account(account) + "/blobServices/default/containers/" + name;
    }

    private static void assign(String scope, String role, String principal) {
        given().contentType("application/json")
                .body("{\"properties\":{\"roleDefinitionId\":\"/subscriptions/" + SUB + DEFINITIONS + role
                        + "\",\"principalId\":\"" + principal + "\"}}")
                .put(scope + "/providers/Microsoft.Authorization/roleAssignments/" + UUID.randomUUID()
                        + ASSIGNMENT_API).then().statusCode(201);
    }

    private static String group(String name, String member) {
        String id = given().contentType("application/json")
                .body("{\"displayName\":\"" + name + "\",\"mailEnabled\":false,\"mailNickname\":\"" + name
                        + "\",\"securityEnabled\":true}")
                .post("/v1.0/groups").then().statusCode(201).extract().path("id");
        if (member != null) {
            given().contentType("application/json")
                    .body("{\"@odata.id\": \"https://graph.microsoft.com/v1.0/directoryObjects/" + member + "\"}")
                    .post("/v1.0/groups/" + id + "/members/$ref").then().statusCode(204);
        }
        return id;
    }

    private static RequestSpecification dfs(String token, String account) {
        return given().auth().oauth2(token).header("x-ms-version", VERSION)
                .header("Host", account + ".dfs.core.windows.net");
    }

    private RequestSpecification admin(String account) {
        return dfs(adminToken, account);
    }

    private RequestSpecification caller(String account) {
        return dfs(callerToken, account);
    }

    /** Sets {@code path}'s ACL as the admin; the root is {@code ""}. */
    private void acl(String account, String path, String acl) {
        admin(account).header("x-ms-acl", acl).patch("/fs/" + path + "?action=setAccessControl")
                .then().statusCode(200);
    }

    /** The ACL that gives the caller {@code permissions} on a path, through a mask that lets all of them through. */
    private String named(String permissions) {
        return "user::rwx,group::r-x,other::---,mask::rwx,user:" + caller + ":" + permissions;
    }

    /**
     * An HNS account whose filesystem {@code fs} holds {@code dir/file.txt} ("hello"), all written by the admin, and
     * where the caller holds no role.
     */
    private void seed(String account) {
        given().contentType("application/json")
                .body("{\"location\": \"eastus\", \"kind\": \"StorageV2\", \"sku\": {\"name\": \"Standard_LRS\"},"
                        + " \"properties\": {\"isHnsEnabled\": true}}")
                .put(account(account) + ARM_API).then().statusCode(anyOf(equalTo(200), equalTo(201), equalTo(202)));
        assign(account(account), BLOB_OWNER, admin);
        admin(account).put("/fs?resource=filesystem").then().statusCode(201);
        admin(account).put("/fs/dir?resource=directory").then().statusCode(201);
        write(adminToken, account, "dir/file.txt", "hello");
    }

    private static void write(String token, String account, String path, String content) {
        dfs(token, account).put("/fs/" + path + "?resource=file").then().statusCode(201);
        dfs(token, account).body(content).patch("/fs/" + path + "?action=append&position=0").then().statusCode(202);
        dfs(token, account).patch("/fs/" + path + "?action=flush&position=" + content.length()).then().statusCode(200);
    }

    @Test
    void thePrincipalThatCreatesAPathOwnsItAndItsParentsGroupOwnsIt() {
        seed("aclowner");
        admin("aclowner").head("/fs/?action=getAccessControl").then().statusCode(200)
                .header("x-ms-owner", admin).header("x-ms-group", admin);
        admin("aclowner").head("/fs/dir/file.txt?action=getAccessControl").then().statusCode(200)
                .header("x-ms-owner", admin).header("x-ms-group", admin);

        acl("aclowner", "", String.format(TRAVERSE, caller));
        acl("aclowner", "dir", named("-wx"));
        caller("aclowner").put("/fs/dir/mine.txt?resource=file").then().statusCode(201);
        caller("aclowner").put("/fs/dir/sub/deep?resource=directory").then().statusCode(201);
        admin("aclowner").head("/fs/dir/mine.txt?action=getAccessControl").then().statusCode(200)
                .header("x-ms-owner", caller).header("x-ms-group", admin);
        admin("aclowner").head("/fs/dir/sub?action=getAccessControl").then().statusCode(200)
                .header("x-ms-owner", caller).header("x-ms-group", admin);
    }

    @Test
    void aPathCreatedWithAnAccountKeyOrSasIsOwnedBySuperuser() {
        Map<String, String> sas = accountSas("b", "sco", "rwdlacup").query();
        given().header("Host", "devstoreaccount1.dfs.core.windows.net").header("x-ms-version", VERSION)
                .queryParams(sas).put("/sasfs?resource=filesystem").then().statusCode(201);
        given().header("Host", "devstoreaccount1.dfs.core.windows.net").header("x-ms-version", VERSION)
                .queryParams(sas).put("/sasfs/a/b.txt?resource=file").then().statusCode(201);
        for (String path : new String[] {"/sasfs/", "/sasfs/a", "/sasfs/a/b.txt"}) {
            given().header("Host", "devstoreaccount1.dfs.core.windows.net").header("x-ms-version", VERSION)
                    .queryParams(sas).head(path + "?action=getAccessControl").then().statusCode(200)
                    .header("x-ms-owner", "$superuser").header("x-ms-group", "$superuser");
        }
    }

    @Test
    void aNamedUserReadsThroughTheMaskWithExecuteOnEveryDirectoryAbove() {
        seed("aclread");
        caller("aclread").get("/fs/dir/file.txt").then().statusCode(403).header("x-ms-error-code", MISMATCH);
        acl("aclread", "", String.format(TRAVERSE, caller));
        acl("aclread", "dir", named("--x"));
        acl("aclread", "dir/file.txt", named("r--"));
        caller("aclread").get("/fs/dir/file.txt").then().statusCode(200).body(equalTo("hello"));
        given().auth().oauth2(callerToken).header("x-ms-version", VERSION).get("/aclread/fs/dir/file.txt")
                .then().statusCode(200).body(equalTo("hello"));
        caller("aclread").body("x").patch("/fs/dir/file.txt?action=append&position=5").then().statusCode(403);

        acl("aclread", "dir", named("r--"));
        caller("aclread").get("/fs/dir/file.txt").then().statusCode(403);
        acl("aclread", "dir", named("--x"));
        acl("aclread", "dir/file.txt", "user::rw-,group::r--,other::---,mask::---,user:" + caller + ":r--");
        caller("aclread").get("/fs/dir/file.txt").then().statusCode(403);
    }

    @Test
    void theOwningGroupNamedGroupsAndOtherGrantToo() {
        seed("aclgroup");
        String readers = group("lake-readers", caller);
        String outsiders = group("lake-outsiders", null);
        acl("aclgroup", "", "user::rwx,group::r-x,other::--x");
        acl("aclgroup", "dir", "user::rwx,group::r-x,other::--x");
        acl("aclgroup", "dir/file.txt", "user::rw-,group::r--,other::---,mask::r--,group:" + outsiders + ":r--");
        caller("aclgroup").get("/fs/dir/file.txt").then().statusCode(403);
        acl("aclgroup", "dir/file.txt", "user::rw-,group::r--,other::---,mask::r--,group:" + readers + ":r--");
        caller("aclgroup").get("/fs/dir/file.txt").then().statusCode(200);
        acl("aclgroup", "dir/file.txt", "user::rw-,group::r--,other::r--");
        caller("aclgroup").get("/fs/dir/file.txt").then().statusCode(200);

        // The owning group is matched by membership: the admin owns the root's group, as a user, which no one joins.
        admin("aclgroup").header("x-ms-group", readers).patch("/fs/dir/file.txt?action=setAccessControl")
                .then().statusCode(200);
        acl("aclgroup", "dir/file.txt", "user::rw-,group::r--,other::---");
        caller("aclgroup").get("/fs/dir/file.txt").then().statusCode(200);
    }

    @Test
    void theBlobDataReaderAppendsWithWriteOnTheFile() {
        seed("aclappend");
        assign(container("aclappend", "fs"), BLOB_READER, caller);
        caller("aclappend").body("!").patch("/fs/dir/file.txt?action=append&position=5").then().statusCode(403);
        acl("aclappend", "", String.format(TRAVERSE, caller));
        acl("aclappend", "dir", named("--x"));
        acl("aclappend", "dir/file.txt", named("-w-"));
        caller("aclappend").body("!").patch("/fs/dir/file.txt?action=append&position=5").then().statusCode(202);
        caller("aclappend").patch("/fs/dir/file.txt?action=flush&position=6").then().statusCode(200);
        caller("aclappend").get("/fs/dir/file.txt").then().statusCode(200).body(equalTo("hello!"));
    }

    @Test
    void creatingAndDeletingNeedWriteAndExecuteOnTheParentAndTheStickyBitKeepsOthersFiles() {
        seed("aclcreate");
        acl("aclcreate", "", String.format(TRAVERSE, caller));
        caller("aclcreate").put("/fs/dir/new.txt?resource=file").then().statusCode(403);
        acl("aclcreate", "dir", named("-wx"));
        caller("aclcreate").put("/fs/dir/new.txt?resource=file").then().statusCode(201);
        given().auth().oauth2(callerToken).header("x-ms-version", VERSION).header("x-ms-blob-type", "BlockBlob")
                .body("blob").put("/aclcreate/fs/dir/blob.txt").then().statusCode(201);
        caller("aclcreate").delete("/fs/dir/new.txt").then().statusCode(202);

        admin("aclcreate").header("x-ms-permissions", "1777").patch("/fs/dir?action=setAccessControl")
                .then().statusCode(200);
        caller("aclcreate").delete("/fs/dir/file.txt").then().statusCode(403);
        caller("aclcreate").delete("/fs/dir/blob.txt").then().statusCode(202);
        admin("aclcreate").header("x-ms-permissions", "0777").patch("/fs/dir?action=setAccessControl")
                .then().statusCode(200);
        caller("aclcreate").delete("/fs/dir/file.txt").then().statusCode(202);
    }

    @Test
    void deletingADirectoryNeedsReadWriteAndExecuteOnEveryDirectoryInIt() {
        seed("acldelete");
        admin("acldelete").put("/fs/dir/sub?resource=directory").then().statusCode(201);
        acl("acldelete", "", named("-wx"));
        acl("acldelete", "dir", named("rwx"));
        caller("acldelete").delete("/fs/dir?recursive=true").then().statusCode(403);
        acl("acldelete", "dir/sub", named("rwx"));
        caller("acldelete").delete("/fs/dir?recursive=true").then().statusCode(202);
    }

    @Test
    void renamingNeedsWriteAndExecuteOnBothParents() {
        seed("aclrename");
        admin("aclrename").put("/fs/to?resource=directory").then().statusCode(201);
        acl("aclrename", "", String.format(TRAVERSE, caller));
        acl("aclrename", "dir", named("-wx"));
        caller("aclrename").header("x-ms-rename-source", "/fs/dir/file.txt").put("/fs/to/file.txt")
                .then().statusCode(403);
        acl("aclrename", "to", named("-wx"));
        caller("aclrename").header("x-ms-rename-source", "/fs/dir/file.txt").put("/fs/to/file.txt")
                .then().statusCode(201);
        admin("aclrename").get("/fs/to/file.txt").then().statusCode(200).body(equalTo("hello"));
    }

    @Test
    void listingADirectoryNeedsReadAndExecuteOnIt() {
        seed("acllist");
        acl("acllist", "", String.format(TRAVERSE, caller));
        acl("acllist", "dir", named("r-x"));
        caller("acllist").get("/fs?resource=filesystem&directory=dir").then().statusCode(200)
                .body(containsString("dir/file.txt"));
        given().auth().oauth2(callerToken).header("x-ms-version", VERSION)
                .get("/acllist/fs?restype=container&comp=list&prefix=dir/").then().statusCode(200)
                .body(containsString("dir/file.txt"));
        caller("acllist").get("/fs?resource=filesystem").then().statusCode(403);
        caller("acllist").head("/fs/dir/file.txt?action=getStatus").then().statusCode(200);
    }

    @Test
    void theOwnerSetsPermissionsAclAndItsGroupsButNeverTheOwner() {
        seed("aclchmod");
        String mine = group("lake-mine", caller);
        String theirs = group("lake-theirs", null);
        assign(container("aclchmod", "fs"), BLOB_CONTRIBUTOR, caller);
        write(callerToken, "aclchmod", "dir/own.txt", "x");
        // Every operation needs execute on the directories above the path, as for the owner's own changes in HDFS.
        caller("aclchmod").header("x-ms-permissions", "0600").patch("/fs/dir/own.txt?action=setAccessControl")
                .then().statusCode(403);
        acl("aclchmod", "", String.format(TRAVERSE, caller));
        acl("aclchmod", "dir", named("--x"));
        caller("aclchmod").header("x-ms-permissions", "0600").patch("/fs/dir/own.txt?action=setAccessControl")
                .then().statusCode(200);
        caller("aclchmod").header("x-ms-acl", "user::rw-,group::---,other::---,mask::r--,user:" + admin + ":r--")
                .patch("/fs/dir/own.txt?action=setAccessControl").then().statusCode(200);
        caller("aclchmod").header("x-ms-group", mine).patch("/fs/dir/own.txt?action=setAccessControl")
                .then().statusCode(200);
        caller("aclchmod").header("x-ms-group", theirs).patch("/fs/dir/own.txt?action=setAccessControl")
                .then().statusCode(403).header("x-ms-error-code", MISMATCH);
        caller("aclchmod").header("x-ms-owner", admin).patch("/fs/dir/own.txt?action=setAccessControl")
                .then().statusCode(403);
        caller("aclchmod").header("x-ms-permissions", "0777").patch("/fs/dir/file.txt?action=setAccessControl")
                .then().statusCode(403);
        admin("aclchmod").head("/fs/dir/own.txt?action=getAccessControl").then().statusCode(200)
                .header("x-ms-owner", caller).header("x-ms-group", mine);
    }

    @Test
    void aDefaultAclIsCopiedIntoTheAccessAclOfNewChildren() {
        seed("acldefault");
        acl("acldefault", "", String.format(TRAVERSE, caller));
        acl("acldefault", "dir", named("--x") + ",default:user::rwx,default:group::r-x,default:other::---,"
                + "default:mask::rwx,default:user:" + caller + ":r-x");
        write(adminToken, "acldefault", "dir/child.txt", "inherited");
        admin("acldefault").put("/fs/dir/sub?resource=directory").then().statusCode(201);
        caller("acldefault").get("/fs/dir/child.txt").then().statusCode(200).body(equalTo("inherited"));
        admin("acldefault").head("/fs/dir/sub?action=getAccessControl").then().statusCode(200)
                .header("x-ms-acl", containsString("default:user:" + caller + ":r-x"))
                .header("x-ms-acl", containsString(",user:" + caller + ":r-x"));
        caller("acldefault").get("/fs/dir/file.txt").then().statusCode(403);
    }

    @Test
    void anAclDoesNotApplyToAPrincipalOfAnotherTenant() {
        seed("acltenant");
        acl("acltenant", "", "user::rwx,group::r-x,other::--x");
        acl("acltenant", "dir", "user::rwx,group::r-x,other::--x");
        acl("acltenant", "dir/file.txt", "user::rw-,group::r--,other::r--");
        String clientId = UUID.randomUUID().toString();
        dfs(StorageDataLakeRolesTest.token(clientId), "acltenant").get("/fs/dir/file.txt").then().statusCode(200);
        String foreign = given().formParam("grant_type", "client_credentials").formParam("client_id", clientId)
                .formParam("client_secret", "unused").formParam("scope", "https://storage.azure.com/.default")
                .when().post("/" + OTHER_TENANT + "/oauth2/v2.0/token")
                .then().statusCode(200).extract().path("access_token");
        dfs(foreign, "acltenant").get("/fs/dir/file.txt").then().statusCode(403).header("x-ms-error-code", MISMATCH);
    }

    @Test
    void checkAccessAnswersWhetherTheAclGrantsTheAskedPermissions() {
        seed("aclcheck");
        acl("aclcheck", "", String.format(TRAVERSE, caller));
        acl("aclcheck", "dir", named("--x"));
        acl("aclcheck", "dir/file.txt", named("r-x"));
        caller("aclcheck").head("/fs/dir/file.txt?action=checkAccess&fsAction=r--").then().statusCode(200);
        caller("aclcheck").head("/fs/dir/file.txt?action=checkAccess&fsAction=r-x").then().statusCode(200);
        caller("aclcheck").head("/fs/dir/file.txt?action=checkAccess&fsAction=rw-").then().statusCode(403)
                .header("x-ms-error-code", MISMATCH);
        caller("aclcheck").head("/fs/dir?action=checkAccess&fsAction=--x").then().statusCode(200);
        caller("aclcheck").head("/fs/dir?action=checkAccess&fsAction=r--").then().statusCode(403);
        caller("aclcheck").head("/fs/dir/missing.txt?action=checkAccess&fsAction=r--").then().statusCode(404);

        acl("aclcheck", "dir", named("r--"));
        caller("aclcheck").head("/fs/dir/file.txt?action=checkAccess&fsAction=r--").then().statusCode(403);
    }

    @Test
    void aCopySourceIsReadThroughItsAcl() {
        seed("aclcopy");
        admin("aclcopy").put("/out?resource=filesystem").then().statusCode(201);
        assign(container("aclcopy", "out"), BLOB_CONTRIBUTOR, caller);
        String source = "http://localhost/aclcopy/fs/dir/file.txt";

        given().auth().oauth2(callerToken).header("x-ms-version", VERSION).header("x-ms-copy-source", source)
                .put("/aclcopy/out/copy.txt").then().statusCode(403)
                .header("x-ms-error-code", "CannotVerifyCopySource");
        acl("aclcopy", "", String.format(TRAVERSE, caller));
        acl("aclcopy", "dir", named("--x"));
        acl("aclcopy", "dir/file.txt", named("r--"));
        given().auth().oauth2(callerToken).header("x-ms-version", VERSION).header("x-ms-copy-source", source)
                .put("/aclcopy/out/copy.txt").then().statusCode(202);
        given().auth().oauth2(callerToken).header("x-ms-version", VERSION).get("/aclcopy/out/copy.txt")
                .then().statusCode(200).body(equalTo("hello"));

        acl("aclcopy", "dir", named("r--"));
        given().auth().oauth2(callerToken).header("x-ms-version", VERSION).header("x-ms-copy-source", source)
                .put("/aclcopy/out/again.txt").then().statusCode(403)
                .header("x-ms-error-code", "CannotVerifyCopySource");
    }

    @Test
    void aUserDelegationSasWithAnUnauthorizedObjectIdIsCheckedAgainstItsAcls() {
        seed("aclsuoid");
        String agent = UUID.randomUUID().toString();
        String key = delegationKey("aclsuoid");
        Map<String, String> agentSas = delegationSas("aclsuoid", "racwdl", agent, key);
        sas("aclsuoid", agentSas).get("/fs/dir/file.txt").then().statusCode(403)
                .header("x-ms-error-code", MISMATCH);
        sas("aclsuoid", delegationSas("aclsuoid", "racwdl", null, key)).get("/fs/dir/file.txt")
                .then().statusCode(200).body(equalTo("hello"));

        String entry = "user::rwx,group::r-x,other::---,mask::rwx,user:" + agent + ":";
        acl("aclsuoid", "", entry + "--x");
        acl("aclsuoid", "dir", entry + "-wx");
        acl("aclsuoid", "dir/file.txt", entry + "r--");
        sas("aclsuoid", agentSas).get("/fs/dir/file.txt").then().statusCode(200).body(equalTo("hello"));
        sas("aclsuoid", agentSas).body("!").patch("/fs/dir/file.txt?action=append&position=5")
                .then().statusCode(403).header("x-ms-error-code", MISMATCH);
        sas("aclsuoid", agentSas).put("/fs/dir/new.txt?resource=file").then().statusCode(201);
        admin("aclsuoid").head("/fs/dir/new.txt?action=getAccessControl").then().statusCode(200)
                .header("x-ms-owner", agent);
        sas("aclsuoid", agentSas).get("/fs?resource=filesystem&directory=dir").then().statusCode(403);
    }

    @Test
    void aRecursiveAclChangeByTheOwnerWithoutARoleChangesOnlyThePathsItOwns() {
        seed("aclrecursive");
        assign(container("aclrecursive", "fs"), BLOB_CONTRIBUTOR, caller);
        acl("aclrecursive", "", String.format(TRAVERSE, caller));
        acl("aclrecursive", "dir", named("-wx"));
        caller("aclrecursive").put("/fs/dir/mine?resource=directory").then().statusCode(201);
        caller("aclrecursive").put("/fs/dir/mine/a.txt?resource=file").then().statusCode(201);
        admin("aclrecursive").put("/fs/dir/mine/0.txt?resource=file").then().statusCode(201);
        String applied = "user::rwx,group::r--,other::---,mask::rwx";

        // Without forceFlag the change stops at the first path it may not change, with no continuation token.
        caller("aclrecursive").header("x-ms-acl", applied)
                .patch("/fs/dir/mine?action=setAccessControlRecursive&mode=set&forceFlag=false")
                .then().statusCode(200).header("x-ms-continuation", nullValue())
                .body("directoriesSuccessful", equalTo(1)).body("filesSuccessful", equalTo(0))
                .body("failureCount", equalTo(1)).body("failedEntries[0].name", equalTo("dir/mine/0.txt"))
                .body("failedEntries[0].type", equalTo("FILE"))
                .body("failedEntries[0].errorMessage",
                        equalTo("This request is not authorized to perform this operation using this permission."));
        admin("aclrecursive").head("/fs/dir/mine/a.txt?action=getAccessControl").then()
                .header("x-ms-acl", "user::rw-,group::r--,other::---");

        caller("aclrecursive").header("x-ms-acl", applied)
                .patch("/fs/dir/mine?action=setAccessControlRecursive&mode=set&forceFlag=true")
                .then().statusCode(200)
                .body("directoriesSuccessful", equalTo(1)).body("filesSuccessful", equalTo(1))
                .body("failureCount", equalTo(1)).body("failedEntries.name", equalTo(List.of("dir/mine/0.txt")));
        admin("aclrecursive").head("/fs/dir/mine/a.txt?action=getAccessControl").then().header("x-ms-acl", applied);
        admin("aclrecursive").head("/fs/dir/mine/0.txt?action=getAccessControl").then()
                .header("x-ms-acl", "user::rw-,group::r--,other::---");

        // Storage Blob Data Owner holds modifyPermissions: every path changes.
        assign(container("aclrecursive", "fs"), BLOB_OWNER, caller);
        caller("aclrecursive").header("x-ms-acl", applied)
                .patch("/fs/dir/mine?action=setAccessControlRecursive&mode=set")
                .then().statusCode(200).body("filesSuccessful", equalTo(2)).body("failureCount", equalTo(0));
    }

    @Test
    void aRecursiveAclChangeWithAnUnauthorizedObjectIdSkipsThePathsItDoesNotOwn() {
        seed("aclrecursivesuoid");
        String agent = UUID.randomUUID().toString();
        admin("aclrecursivesuoid").put("/fs/dir/other.txt?resource=file").then().statusCode(201);
        acl("aclrecursivesuoid", "", "user::--x,group::--x,other::--x");
        for (String path : new String[] {"dir", "dir/file.txt"}) {
            admin("aclrecursivesuoid").header("x-ms-owner", agent).header("x-ms-permissions", "0777")
                    .patch("/fs/" + path + "?action=setAccessControl").then().statusCode(200);
        }
        // As the Java SDK's recorded setACLRecursiveContinueOnFailure: Ownership and Permissions in the SAS do not
        // stand for owning the path.
        Map<String, String> agentSas =
                delegationSas("aclrecursivesuoid", "racwdlmeop", agent, delegationKey("aclrecursivesuoid"));
        sas("aclrecursivesuoid", agentSas).header("x-ms-acl", "user::rwx,group::r--,other::---,mask::rwx")
                .patch("/fs/dir?action=setAccessControlRecursive&mode=set&forceFlag=true")
                .then().statusCode(200)
                .body("directoriesSuccessful", equalTo(1)).body("filesSuccessful", equalTo(1))
                .body("failureCount", equalTo(1)).body("failedEntries.name", equalTo(List.of("dir/other.txt")));
    }

    @Test
    void anAuthorizedObjectIdSetsOnlyItselfAsOwnerItsGroupsAndThePermissionsOfWhatItOwns() {
        seed("aclsaoid");
        String mine = group("lake-saoid-mine", caller);
        String theirs = group("lake-saoid-theirs", null);
        String key = delegationKey("aclsaoid");
        Map<String, String> permissions = delegationSas("aclsaoid", "rwp", caller, null, key);
        Map<String, String> ownership = delegationSas("aclsaoid", "rwop", caller, null, key);

        // Permissions or an ACL on a path the object id does not own need Ownership too.
        sas("aclsaoid", permissions).header("x-ms-permissions", "0750")
                .patch("/fs/dir/file.txt?action=setAccessControl").then().statusCode(403)
                .header("x-ms-error-code", MISMATCH);
        sas("aclsaoid", ownership).header("x-ms-permissions", "0750")
                .patch("/fs/dir/file.txt?action=setAccessControl").then().statusCode(200);

        // A new owner must be the object id itself; a new group, one it is a member of.
        sas("aclsaoid", ownership).header("x-ms-owner", admin)
                .patch("/fs/dir/file.txt?action=setAccessControl").then().statusCode(403)
                .header("x-ms-error-code", MISMATCH);
        sas("aclsaoid", ownership).header("x-ms-group", theirs)
                .patch("/fs/dir/file.txt?action=setAccessControl").then().statusCode(403)
                .header("x-ms-error-code", MISMATCH);
        sas("aclsaoid", ownership).header("x-ms-owner", caller).header("x-ms-group", mine)
                .patch("/fs/dir/file.txt?action=setAccessControl").then().statusCode(200);

        // Once it owns the path, Permissions alone will do.
        sas("aclsaoid", permissions).header("x-ms-acl", "user::rwx,group::r--,other::---")
                .patch("/fs/dir/file.txt?action=setAccessControl").then().statusCode(200);
        admin("aclsaoid").head("/fs/dir/file.txt?action=getAccessControl").then().statusCode(200)
                .header("x-ms-owner", caller).header("x-ms-group", mine)
                .header("x-ms-acl", "user::rwx,group::r--,other::---");
    }

    @Test
    void aRecursiveAclChangeWithAnAuthorizedObjectIdNeedsOwnershipForWhatItDoesNotOwn() {
        seed("aclsaoidrecursive");
        String key = delegationKey("aclsaoidrecursive");
        admin("aclsaoidrecursive").header("x-ms-owner", caller).patch("/fs/dir?action=setAccessControl")
                .then().statusCode(200);
        String applied = "user::rwx,group::r--,other::---,mask::rwx";

        sas("aclsaoidrecursive", delegationSas("aclsaoidrecursive", "rwp", caller, null, key))
                .header("x-ms-acl", applied)
                .patch("/fs/dir?action=setAccessControlRecursive&mode=set&forceFlag=true")
                .then().statusCode(200).body("directoriesSuccessful", equalTo(1))
                .body("failedEntries.name", equalTo(List.of("dir/file.txt")));
        sas("aclsaoidrecursive", delegationSas("aclsaoidrecursive", "rwop", caller, null, key))
                .header("x-ms-acl", applied)
                .patch("/fs/dir?action=setAccessControlRecursive&mode=set&forceFlag=true")
                .then().statusCode(200).body("directoriesSuccessful", equalTo(1))
                .body("filesSuccessful", equalTo(1)).body("failureCount", equalTo(0));
    }

    @Test
    void anAuthorizedObjectIdDeletesOrRenamesUnderTheStickyBitOnlyWhatItOwnsUnlessTheSasGrantsOwnership() {
        seed("aclsaoidsticky");
        String key = delegationKey("aclsaoidsticky");
        Map<String, String> plain = delegationSas("aclsaoidsticky", "racwdlm", caller, null, key);
        Map<String, String> ownership = delegationSas("aclsaoidsticky", "racwdlmo", caller, null, key);
        admin("aclsaoidsticky").put("/fs/dir/other.txt?resource=file").then().statusCode(201);
        admin("aclsaoidsticky").header("x-ms-permissions", "1777").patch("/fs/dir?action=setAccessControl")
                .then().statusCode(200);

        // Neither the directory nor the file is the object id's.
        sas("aclsaoidsticky", plain).delete("/fs/dir/file.txt").then().statusCode(403)
                .header("x-ms-error-code", MISMATCH);
        given().header("x-ms-version", VERSION).queryParams(plain).delete("/aclsaoidsticky/fs/dir/file.txt")
                .then().statusCode(403);
        sas("aclsaoidsticky", plain).header("x-ms-rename-source", "/fs/dir/file.txt?" + query(plain))
                .put("/fs/dir/moved.txt").then().statusCode(403).header("x-ms-error-code", MISMATCH);

        // What it creates it owns, and deletes.
        sas("aclsaoidsticky", plain).put("/fs/dir/mine.txt?resource=file").then().statusCode(201);
        sas("aclsaoidsticky", plain).delete("/fs/dir/mine.txt").then().statusCode(202);

        // Ownership in the SAS lets it act as the owner.
        sas("aclsaoidsticky", ownership).header("x-ms-rename-source", "/fs/dir/file.txt?" + query(ownership))
                .put("/fs/dir/moved.txt").then().statusCode(201);
        sas("aclsaoidsticky", ownership).delete("/fs/dir/moved.txt").then().statusCode(202);
        given().header("x-ms-version", VERSION).queryParams(ownership).delete("/aclsaoidsticky/fs/dir/other.txt")
                .then().statusCode(202);
    }

    @Test
    void anUnauthorizedObjectIdWithOwnershipActsAsTheOwnerUnderTheStickyBit() {
        seed("aclsuoidsticky");
        String key = delegationKey("aclsuoidsticky");
        acl("aclsuoidsticky", "", String.format(TRAVERSE, caller));
        acl("aclsuoidsticky", "dir", named("-wx"));
        admin("aclsuoidsticky").header("x-ms-permissions", "1777").patch("/fs/dir?action=setAccessControl")
                .then().statusCode(200);

        sas("aclsuoidsticky", delegationSas("aclsuoidsticky", "racwdl", caller, key)).delete("/fs/dir/file.txt")
                .then().statusCode(403).header("x-ms-error-code", MISMATCH);
        sas("aclsuoidsticky", delegationSas("aclsuoidsticky", "racwdlo", caller, key)).delete("/fs/dir/file.txt")
                .then().statusCode(202);
    }

    @Test
    void anObjectIdCreatesPathsOwnedOnlyByItselfAndItsGroups() {
        seed("aclcreateowner");
        String mine = group("lake-create-mine", caller);
        String theirs = group("lake-create-theirs", null);
        String key = delegationKey("aclcreateowner");
        Map<String, String> authorized = delegationSas("aclcreateowner", "racwdl", caller, null, key);
        Map<String, String> unauthorized = delegationSas("aclcreateowner", "racwdl", caller, key);
        acl("aclcreateowner", "", String.format(TRAVERSE, caller));
        acl("aclcreateowner", "dir", named("-wx"));

        for (Map<String, String> sas : List.of(authorized, unauthorized)) {
            sas("aclcreateowner", sas).header("x-ms-owner", admin).put("/fs/dir/a.txt?resource=file")
                    .then().statusCode(403).header("x-ms-error-code", MISMATCH);
            sas("aclcreateowner", sas).header("x-ms-group", theirs).put("/fs/dir/a.txt?resource=file")
                    .then().statusCode(403).header("x-ms-error-code", MISMATCH);
        }
        sas("aclcreateowner", authorized).header("x-ms-owner", caller).header("x-ms-group", mine)
                .put("/fs/dir/a.txt?resource=file").then().statusCode(201);
        sas("aclcreateowner", unauthorized).header("x-ms-owner", caller).header("x-ms-group", mine)
                .put("/fs/dir/b.txt?resource=file").then().statusCode(201);
        for (String path : List.of("dir/a.txt", "dir/b.txt")) {
            admin("aclcreateowner").head("/fs/" + path + "?action=getAccessControl").then().statusCode(200)
                    .header("x-ms-owner", caller).header("x-ms-group", mine);
        }
    }

    /** The value of a user delegation key the admin gets for {@code account}. */
    private String delegationKey(String account) {
        OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC).withNano(0);
        return given().auth().oauth2(adminToken).header("x-ms-version", VERSION)
                .body("<KeyInfo><Start>" + now.minusMinutes(5) + "</Start><Expiry>" + now.plusHours(1)
                        + "</Expiry></KeyInfo>")
                .post("/" + account + "?restype=service&comp=userdelegationkey")
                .then().statusCode(200).extract().xmlPath().getString("UserDelegationKey.Value");
    }

    /**
     * A user delegation SAS (2020-12-06 layout) on filesystem {@code fs} of {@code account}, with {@code agent} as
     * its {@code suoid} when not null, signed with {@code key}.
     */
    private static Map<String, String> delegationSas(String account, String permissions, String agent, String key) {
        return delegationSas(account, permissions, null, agent, key);
    }

    /**
     * A user delegation SAS (2020-12-06 layout) on filesystem {@code fs} of {@code account}, with {@code saoid} and
     * {@code suoid} when not null, signed with {@code key}.
     */
    private static Map<String, String> delegationSas(String account, String permissions, String saoid, String suoid,
                                                     String key) {
        OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC).withNano(0);
        String st = now.minusMinutes(5).toString();
        String se = now.plusHours(1).toString();
        String version = "2020-12-06";
        String skoid = "00000000-0000-0000-0000-000000000000";
        String stringToSign = String.join("\n", permissions, st, se, "/blob/" + account + "/fs", skoid, skoid, st,
                se, "b", version, saoid == null ? "" : saoid, suoid == null ? "" : suoid, "", "", "", version, "c",
                "", "", "", "", "", "", "");
        Map<String, String> query = new HashMap<>(Map.ofEntries(Map.entry("sv", version),
                Map.entry("st", st), Map.entry("se", se), Map.entry("skoid", skoid), Map.entry("sktid", skoid),
                Map.entry("skt", st), Map.entry("ske", se), Map.entry("sks", "b"), Map.entry("skv", version),
                Map.entry("sr", "c"), Map.entry("sp", permissions), Map.entry("sig", hmac(key, stringToSign))));
        if (saoid != null) {
            query.put("saoid", saoid);
        }
        if (suoid != null) {
            query.put("suoid", suoid);
        }
        return query;
    }

    /** {@code sas} as a query string, for the source of a rename. */
    private static String query(Map<String, String> sas) {
        return sas.entrySet().stream()
                .map(entry -> entry.getKey() + "=" + URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
    }

    private static RequestSpecification sas(String account, Map<String, String> sas) {
        return given().header("x-ms-version", VERSION).header("Host", account + ".dfs.core.windows.net")
                .queryParams(sas);
    }
}
