package io.floci.az.services;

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
import java.util.Map;
import java.util.UUID;

import static io.floci.az.testing.StorageSigning.accountSas;
import static io.floci.az.testing.StorageSigning.tokenFor;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;

/**
 * {@code parity-overrides.strict-data-roles} on Blob, Queue and Table, with {@code strict-storage-access} verifying
 * the Bearer token first: the token's principal must hold a role whose actions or data actions cover the operation,
 * at the container, queue or table, the account or above, as Learn's "Permissions for calling data operations" lists
 * them. The refusal is {@code 403 AuthorizationPermissionMismatch}. Shared Key requests are not checked by role.
 */
@QuarkusTest
@TestProfile(StorageDataRolesTest.Profile.class)
@DisplayName("Storage: parity-overrides.strict-data-roles checks a Bearer caller's role")
class StorageDataRolesTest {

    public static class Profile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("floci-az.parity-overrides.strict-storage-access", "true",
                    "floci-az.parity-overrides.strict-data-roles", "true");
        }
    }

    private static final String SUB = "23600000-0000-4000-8000-000000000002";
    private static final String RG = "/subscriptions/" + SUB + "/resourceGroups/storage-roles-rg";
    private static final String ARM_API = "?api-version=2023-05-01";
    private static final String ASSIGNMENT_API = "?api-version=2022-04-01";
    private static final String DEFINITIONS = "/providers/Microsoft.Authorization/roleDefinitions/";
    private static final String VERSION = "2023-11-03";
    private static final String MISMATCH = "AuthorizationPermissionMismatch";
    private static final String BLOB_READER = "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1";
    private static final String BLOB_CONTRIBUTOR = "ba92f5b4-2d11-453d-a403-e96b0029c9fe";
    private static final String QUEUE_READER = "19e7f393-937e-4f77-808e-94535e297925";
    private static final String QUEUE_SENDER = "c6a89b2d-59bc-44d0-9896-0f6e12d7b80a";
    private static final String QUEUE_CONTRIBUTOR = "974c5e8b-45b9-4653-ba55-5f855dd0fb88";
    private static final String TABLE_READER = "76199698-9eea-4c19-bc75-cec21354c6b6";
    private static final String TABLE_CONTRIBUTOR = "0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3";
    private static final String OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
    private static final String BLOB_OWNER = "b7e6dc6d-f1e8-4753-8033-0f276bb0955b";

    private String token;
    private String principal;

    @BeforeEach
    void reset() {
        given().post("/_floci/state/reset").then().statusCode(200);
        token = tokenFor("https://storage.azure.com");
        principal = JsonPath.from(new String(Base64.getUrlDecoder().decode(token.split("\\.")[1]),
                StandardCharsets.UTF_8)).getString("oid");
    }

    private static String account(String name) {
        return RG + "/providers/Microsoft.Storage/storageAccounts/" + name;
    }

    private static void createAccount(String name) {
        given().contentType("application/json")
                .body("{\"location\": \"eastus\", \"kind\": \"StorageV2\", \"sku\": {\"name\": \"Standard_LRS\"}}")
                .put(account(name) + ARM_API).then().statusCode(anyOf(equalTo(200), equalTo(201), equalTo(202)));
    }

    private String assign(String scope, String role) {
        String id = scope + "/providers/Microsoft.Authorization/roleAssignments/" + UUID.randomUUID();
        given().contentType("application/json")
                .body("{\"properties\":{\"roleDefinitionId\":\"/subscriptions/" + SUB + DEFINITIONS + role
                        + "\",\"principalId\":\"" + principal + "\"}}")
                .put(id + ASSIGNMENT_API).then().statusCode(201);
        return id;
    }

    private static void unassign(String id) {
        given().delete(id + ASSIGNMENT_API).then().statusCode(anyOf(equalTo(200), equalTo(204)));
    }

    private RequestSpecification bearer() {
        return given().auth().oauth2(token).header("x-ms-version", VERSION);
    }

    @Test
    void aBlobCallerWithoutARoleIsRefusedAndWritesNothing() {
        createAccount("rolesnone");
        bearer().put("/rolesnone/c?restype=container").then().statusCode(403)
                .header("x-ms-error-code", MISMATCH)
                .body(containsString("<Code>AuthorizationPermissionMismatch</Code>"))
                .body(containsString("This request is not authorized to perform this operation using this permission."));
        bearer().get("/rolesnone?comp=list").then().statusCode(403);
        assign(account("rolesnone"), BLOB_CONTRIBUTOR);
        bearer().get("/rolesnone?comp=list").then().statusCode(200).body(containsString("<Containers"))
                .body(not(containsString("<Name>c</Name>")));
    }

    @Test
    void theBlobDataReaderReadsButCannotWrite() {
        createAccount("rolesreader");
        String contributor = assign(account("rolesreader"), BLOB_CONTRIBUTOR);
        bearer().put("/rolesreader/c?restype=container").then().statusCode(201);
        bearer().header("x-ms-blob-type", "BlockBlob").body("hi").put("/rolesreader/c/b").then().statusCode(201);
        unassign(contributor);
        assign(account("rolesreader") + "/blobServices/default/containers/c", BLOB_READER);

        bearer().get("/rolesreader/c/b").then().statusCode(200).body(equalTo("hi"));
        bearer().get("/rolesreader/c?restype=container&comp=list").then().statusCode(200);
        bearer().header("x-ms-blob-type", "BlockBlob").body("no").put("/rolesreader/c/b")
                .then().statusCode(403).header("x-ms-error-code", MISMATCH);
        bearer().delete("/rolesreader/c/b").then().statusCode(403);
        bearer().delete("/rolesreader/c?restype=container").then().statusCode(403);
    }

    @Test
    void aBlobRoleOnOneContainerGrantsNothingInAnother() {
        createAccount("rolesscope");
        String contributor = assign(account("rolesscope"), BLOB_CONTRIBUTOR);
        bearer().put("/rolesscope/granted?restype=container").then().statusCode(201);
        bearer().put("/rolesscope/other?restype=container").then().statusCode(201);
        unassign(contributor);
        assign(account("rolesscope") + "/blobServices/default/containers/granted", BLOB_CONTRIBUTOR);

        bearer().header("x-ms-blob-type", "BlockBlob").body("a").put("/rolesscope/granted/b").then().statusCode(201);
        bearer().header("x-ms-blob-type", "BlockBlob").body("a").put("/rolesscope/other/b").then().statusCode(403);
    }

    @Test
    void aControlPlaneOwnerManagesContainersButReadsNoBlob() {
        createAccount("rolesowner");
        assign(RG, OWNER);
        bearer().put("/rolesowner/c?restype=container").then().statusCode(201);
        bearer().header("x-ms-blob-type", "BlockBlob").body("a").put("/rolesowner/c/b").then().statusCode(403);
        bearer().get("/rolesowner/c?restype=container&comp=list").then().statusCode(403);
    }

    @Test
    void aSasRequestIsNotCheckedByRole() {
        given().queryParams(accountSas("b", "sco", "c").query()).header("x-ms-version", VERSION)
                .put("/devstoreaccount1/sas-c?restype=container").then().statusCode(201);
    }

    @Test
    void removingTheAssignmentCutsTheCallerOff() {
        createAccount("rolesrevoke");
        String contributor = assign("/subscriptions/" + SUB, BLOB_CONTRIBUTOR);
        bearer().put("/rolesrevoke/c?restype=container").then().statusCode(201);
        unassign(contributor);
        bearer().get("/rolesrevoke/c?restype=container&comp=list").then().statusCode(403);
    }

    @Test
    void anAccountWithoutAnArmResourceRefusesEveryRoleCheckedRequest() {
        assign("/subscriptions/" + SUB, BLOB_CONTRIBUTOR);
        bearer().get("/devstoreaccount1?comp=list").then().statusCode(403).header("x-ms-error-code", MISMATCH);
    }

    @Test
    void aCopyWithinTheAccountNeedsReadOnTheSource() {
        createAccount("rolescopy");
        String contributor = assign(account("rolescopy"), BLOB_CONTRIBUTOR);
        bearer().put("/rolescopy/src?restype=container").then().statusCode(201);
        bearer().put("/rolescopy/dst?restype=container").then().statusCode(201);
        bearer().header("x-ms-blob-type", "BlockBlob").body("source").put("/rolescopy/src/b").then().statusCode(201);
        unassign(contributor);
        assign(account("rolescopy") + "/blobServices/default/containers/dst", BLOB_CONTRIBUTOR);
        String source = "http://localhost/rolescopy/src/b";

        bearer().header("x-ms-copy-source", source).put("/rolescopy/dst/async").then().statusCode(403)
                .header("x-ms-error-code", "CannotVerifyCopySource")
                .body(containsString("This request is not authorized to perform this operation using this permission."));
        bearer().header("x-ms-copy-source", source).header("x-ms-requires-sync", "true")
                .header("x-ms-copy-source-authorization", "Bearer " + token)
                .put("/rolescopy/dst/sync").then().statusCode(403)
                .header("x-ms-error-code", "CannotVerifyCopySource");
        bearer().get("/rolescopy/dst?restype=container&comp=list").then().statusCode(200)
                .body(not(containsString("<Name>async</Name>"))).body(not(containsString("<Name>sync</Name>")));

        assign(account("rolescopy") + "/blobServices/default/containers/src", BLOB_READER);
        bearer().header("x-ms-copy-source", source).put("/rolescopy/dst/async").then().statusCode(202);
        bearer().get("/rolescopy/dst/async").then().statusCode(200).body(equalTo("source"));
    }

    @Test
    void theCopySourceTokenNeedsReadOnTheSource() {
        createAccount("rolesurl");
        String contributor = assign(account("rolesurl"), BLOB_CONTRIBUTOR);
        bearer().put("/rolesurl/src?restype=container").then().statusCode(201);
        bearer().put("/rolesurl/dst?restype=container").then().statusCode(201);
        bearer().header("x-ms-blob-type", "BlockBlob").body("source").put("/rolesurl/src/b").then().statusCode(201);
        unassign(contributor);
        assign(account("rolesurl") + "/blobServices/default/containers/dst", BLOB_CONTRIBUTOR);
        String source = "http://localhost/rolesurl/src/b";

        bearer().header("x-ms-blob-type", "BlockBlob").header("x-ms-copy-source", source)
                .header("x-ms-copy-source-authorization", "Bearer " + token)
                .put("/rolesurl/dst/from-url").then().statusCode(403)
                .header("x-ms-error-code", "CannotVerifyCopySource");

        assign(account("rolesurl") + "/blobServices/default/containers/src", BLOB_READER);
        bearer().header("x-ms-blob-type", "BlockBlob").header("x-ms-copy-source", source)
                .header("x-ms-copy-source-authorization", "Bearer " + token)
                .put("/rolesurl/dst/from-url").then().statusCode(201);
        bearer().get("/rolesurl/dst/from-url").then().statusCode(200).body(equalTo("source"));
    }

    @Test
    void aRoleRefusedCopySourceIsDetailedFromVersion20240204() {
        createAccount("rolesdetail");
        String contributor = assign(account("rolesdetail"), BLOB_CONTRIBUTOR);
        bearer().put("/rolesdetail/src?restype=container").then().statusCode(201);
        bearer().put("/rolesdetail/dst?restype=container").then().statusCode(201);
        bearer().header("x-ms-blob-type", "BlockBlob").body("source").put("/rolesdetail/src/b").then().statusCode(201);
        unassign(contributor);
        assign(account("rolesdetail") + "/blobServices/default/containers/dst", BLOB_CONTRIBUTOR);
        String source = "http://localhost/rolesdetail/src/b";
        String message = "This request is not authorized to perform this operation using this permission.";

        given().auth().oauth2(token).header("x-ms-version", "2025-11-05").header("x-ms-copy-source", source)
                .put("/rolesdetail/dst/async").then().statusCode(403)
                .header("x-ms-error-code", "CannotVerifyCopySource")
                .header("x-ms-copy-source-status-code", "403")
                .header("x-ms-copy-source-error-code", MISMATCH)
                .body(containsString("<CopySourceStatusCode>403</CopySourceStatusCode>"))
                .body(containsString("<CopySourceErrorCode>" + MISMATCH + "</CopySourceErrorCode>"))
                .body(containsString("<CopySourceErrorMessage>" + message + "</CopySourceErrorMessage>"));
        given().auth().oauth2(token).header("x-ms-version", "2025-11-05").header("x-ms-blob-type", "BlockBlob")
                .header("x-ms-copy-source", source).header("x-ms-copy-source-authorization", "Bearer " + token)
                .put("/rolesdetail/dst/from-url").then().statusCode(403)
                .header("x-ms-error-code", "CannotVerifyCopySource")
                .header("x-ms-copy-source-status-code", "403")
                .header("x-ms-copy-source-error-code", MISMATCH)
                .body(containsString("<CopySourceErrorCode>" + MISMATCH + "</CopySourceErrorCode>"));
        bearer().header("x-ms-copy-source", source).put("/rolesdetail/dst/async").then().statusCode(403)
                .header("x-ms-copy-source-error-code", nullValue())
                .body(not(containsString("<CopySourceErrorCode>")));
    }

    @Test
    void aWriteThatSetsTagsAlsoNeedsTagsWrite() {
        createAccount("rolestags");
        assign(account("rolestags"), BLOB_CONTRIBUTOR);
        bearer().put("/rolestags/c?restype=container").then().statusCode(201);
        bearer().header("x-ms-blob-type", "BlockBlob").body("source").put("/rolestags/c/src").then().statusCode(201);
        String source = "http://localhost/rolestags/c/src";

        bearer().header("x-ms-blob-type", "BlockBlob").header("x-ms-tags", "k=v").body("a")
                .put("/rolestags/c/put").then().statusCode(403).header("x-ms-error-code", MISMATCH);
        bearer().header("x-ms-tags", "k=v").contentType("application/xml")
                .body("<?xml version=\"1.0\" encoding=\"utf-8\"?><BlockList></BlockList>")
                .put("/rolestags/c/list?comp=blocklist").then().statusCode(403).header("x-ms-error-code", MISMATCH);
        bearer().header("x-ms-copy-source", source).header("x-ms-tags", "k=v")
                .put("/rolestags/c/copy").then().statusCode(403).header("x-ms-error-code", MISMATCH);
        bearer().header("x-ms-blob-type", "BlockBlob").header("x-ms-copy-source", source)
                .header("x-ms-copy-source-authorization", "Bearer " + token)
                .header("x-ms-copy-source-tag-option", "COPY")
                .put("/rolestags/c/from-url").then().statusCode(403).header("x-ms-error-code", MISMATCH);
        bearer().get("/rolestags/c?restype=container&comp=list").then().statusCode(200)
                .body(not(containsString("<Name>put</Name>"))).body(not(containsString("<Name>list</Name>")))
                .body(not(containsString("<Name>copy</Name>"))).body(not(containsString("<Name>from-url</Name>")));

        assign(account("rolestags") + "/blobServices/default/containers/c", BLOB_OWNER);
        bearer().header("x-ms-blob-type", "BlockBlob").header("x-ms-tags", "k=v").body("a")
                .put("/rolestags/c/put").then().statusCode(201);
        bearer().get("/rolestags/c/put?comp=tags").then().statusCode(200).body(containsString("<Key>k</Key>"));
    }

    @Test
    void copyingTheSourceTagsNeedsTagsReadOnTheSource() {
        createAccount("rolessrctags");
        String owner = assign(account("rolessrctags"), BLOB_OWNER);
        bearer().put("/rolessrctags/src?restype=container").then().statusCode(201);
        bearer().put("/rolessrctags/dst?restype=container").then().statusCode(201);
        bearer().header("x-ms-blob-type", "BlockBlob").header("x-ms-tags", "k=v").body("source")
                .put("/rolessrctags/src/b").then().statusCode(201);
        unassign(owner);
        assign(account("rolessrctags") + "/blobServices/default/containers/dst", BLOB_OWNER);
        String reader = assign(account("rolessrctags") + "/blobServices/default/containers/src", BLOB_READER);
        String source = "http://localhost/rolessrctags/src/b";

        bearer().header("x-ms-blob-type", "BlockBlob").header("x-ms-copy-source", source)
                .header("x-ms-copy-source-authorization", "Bearer " + token)
                .header("x-ms-copy-source-tag-option", "COPY")
                .put("/rolessrctags/dst/from-url").then().statusCode(403)
                .header("x-ms-error-code", "CannotVerifyCopySource");
        bearer().header("x-ms-blob-type", "BlockBlob").header("x-ms-copy-source", source)
                .header("x-ms-copy-source-authorization", "Bearer " + token)
                .put("/rolessrctags/dst/untagged").then().statusCode(201);

        unassign(reader);
        assign(account("rolessrctags") + "/blobServices/default/containers/src", BLOB_OWNER);
        bearer().header("x-ms-blob-type", "BlockBlob").header("x-ms-copy-source", source)
                .header("x-ms-copy-source-authorization", "Bearer " + token)
                .header("x-ms-copy-source-tag-option", "COPY")
                .put("/rolessrctags/dst/from-url").then().statusCode(201);
        bearer().get("/rolessrctags/dst/from-url?comp=tags").then().statusCode(200)
                .body(containsString("<Key>k</Key>"));
    }

    @Test
    void queueRolesSplitSendingPeekingAndReceiving() {
        createAccount("rolesqueue");
        String contributor = assign(account("rolesqueue"), QUEUE_CONTRIBUTOR);
        given().auth().oauth2(token).header("x-ms-version", VERSION).put("/rolesqueue-queue/q").then().statusCode(201);
        unassign(contributor);
        bearer().put("/rolesqueue-queue/q2").then().statusCode(403).header("x-ms-error-code", MISMATCH)
                .body(containsString("<Code>AuthorizationPermissionMismatch</Code>"));

        String sender = assign(account("rolesqueue") + "/queueServices/default/queues/q", QUEUE_SENDER);
        bearer().contentType("application/xml").body("<QueueMessage><MessageText>hi</MessageText></QueueMessage>")
                .post("/rolesqueue-queue/q/messages").then().statusCode(201);
        bearer().get("/rolesqueue-queue/q/messages?peekonly=true").then().statusCode(403);
        unassign(sender);

        assign(account("rolesqueue") + "/queueServices/default/queues/q", QUEUE_READER);
        bearer().get("/rolesqueue-queue/q/messages?peekonly=true").then().statusCode(200)
                .body(containsString("hi"));
        bearer().get("/rolesqueue-queue/q/messages").then().statusCode(403);
        bearer().delete("/rolesqueue-queue/q/messages").then().statusCode(403);
    }

    @Test
    void tableRolesSplitReadingAndWritingEntities() {
        createAccount("rolestable");
        String contributor = assign(account("rolestable"), TABLE_CONTRIBUTOR);
        bearer().contentType("application/json").body("{\"TableName\":\"t\"}").post("/rolestable-table/Tables")
                .then().statusCode(201);
        bearer().contentType("application/json").body("{\"PartitionKey\":\"p\",\"RowKey\":\"r\",\"v\":1}")
                .post("/rolestable-table/t").then().statusCode(201);
        unassign(contributor);

        bearer().get("/rolestable-table/t()").then().statusCode(403)
                .body(containsString("\"code\":\"AuthorizationPermissionMismatch\""));
        assign(account("rolestable") + "/tableServices/default/tables/t", TABLE_READER);
        bearer().get("/rolestable-table/t()").then().statusCode(200).body(containsString("\"RowKey\":\"r\""));
        bearer().contentType("application/json").body("{\"PartitionKey\":\"p\",\"RowKey\":\"r2\"}")
                .post("/rolestable-table/t").then().statusCode(403);
        bearer().header("If-Match", "*").delete("/rolestable-table/t(PartitionKey='p',RowKey='r')")
                .then().statusCode(403);
        bearer().delete("/rolestable-table/Tables('t')").then().statusCode(403);
    }
}
