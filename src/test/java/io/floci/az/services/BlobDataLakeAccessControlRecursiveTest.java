package io.floci.az.services;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.ExtractableResponse;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * Data Lake Path - Update with {@code action=setAccessControlRecursive}, as Learn's Path - Update page and the Java
 * SDK's recorded live tests ({@code DirectoryApiTests.setACLRecursive*}, {@code updateACLRecursive},
 * {@code removeACLRecursive}) show it: the ACL applied to a directory and everything below it, counted in a
 * {@code SetAccessControlRecursiveResponse}, in batches of {@code maxRecords} chained by {@code x-ms-continuation}.
 */
@QuarkusTest
class BlobDataLakeAccessControlRecursiveTest {

    private static final String DFS = "devstoreaccount1.dfs.core.windows.net";
    private static final String ACL = "user::rwx,group::r--,other::---,mask::rwx";

    @BeforeEach
    void reset() {
        given().post("/_floci/state/reset").then().statusCode(200);
    }

    private static RequestSpecification dfs() {
        return given().header("Host", DFS).header("x-ms-version", "2023-11-03");
    }

    /** The Java SDK's standard tree: {@code top} with two subdirectories holding three files, and a fourth file. */
    private static void standardTree() {
        dfs().put("/fs?resource=filesystem").then().statusCode(201);
        dfs().put("/fs/top?resource=directory").then().statusCode(201);
        dfs().put("/fs/top/sub1?resource=directory").then().statusCode(201);
        dfs().put("/fs/top/sub1/a.txt?resource=file").then().statusCode(201);
        dfs().put("/fs/top/sub1/b.txt?resource=file").then().statusCode(201);
        dfs().put("/fs/top/sub2?resource=directory").then().statusCode(201);
        dfs().put("/fs/top/sub2/c.txt?resource=file").then().statusCode(201);
        dfs().put("/fs/top/d.txt?resource=file").then().statusCode(201);
    }

    private static ExtractableResponse<Response> recursive(String path, String mode, String acl,
                                                           Map<String, ?> query) {
        return dfs().header("x-ms-acl", acl).queryParams(query)
                .queryParam("action", "setAccessControlRecursive").queryParam("mode", mode)
                .patch("/fs/" + path).then().statusCode(200).extract();
    }

    private static String acl(String path) {
        return dfs().head("/fs/" + path + "?action=getAccessControl").then().statusCode(200).extract()
                .header("x-ms-acl");
    }

    @Test
    void setReplacesTheAclOfTheDirectoryAndEverythingBelowIt() {
        standardTree();
        ExtractableResponse<Response> result = recursive("top", "set", ACL, Map.of("forceFlag", "false"));

        assertEquals(3, result.jsonPath().getInt("directoriesSuccessful"));
        assertEquals(4, result.jsonPath().getInt("filesSuccessful"));
        assertEquals(0, result.jsonPath().getInt("failureCount"));
        assertEquals(List.of(), result.jsonPath().getList("failedEntries"));
        assertNull(result.header("x-ms-continuation"));
        for (String path : List.of("top", "top/sub1", "top/sub1/a.txt", "top/sub2/c.txt", "top/d.txt")) {
            assertEquals(ACL, acl(path));
        }
        dfs().head("/fs/top/d.txt?action=getAccessControl").then().header("x-ms-permissions", "rwxrwx---+");
    }

    @Test
    void aFileIsChangedAlone() {
        standardTree();
        ExtractableResponse<Response> result = recursive("top/d.txt", "set", ACL, Map.of());

        assertEquals(0, result.jsonPath().getInt("directoriesSuccessful"));
        assertEquals(1, result.jsonPath().getInt("filesSuccessful"));
        assertEquals(ACL, acl("top/d.txt"));
        assertEquals("user::rw-,group::r--,other::---", acl("top/sub1/a.txt"));
    }

    @Test
    void modifyAddsOrReplacesEntriesAndRemoveTakesThemOut() {
        standardTree();
        String named = "user:5f1c6a2e-0000-4000-8000-000000000001";
        recursive("top", "modify", named + ":r-x,default:user::rwx,default:group::r-x,default:other::---",
                Map.of());
        assertEquals("user::rwx,group::r-x,other::---," + named + ":r-x,default:user::rwx,default:group::r-x,"
                + "default:other::---", acl("top/sub1"));
        // A file has no default ACL.
        assertEquals("user::rw-,group::r--,other::---," + named + ":r-x", acl("top/sub1/a.txt"));

        recursive("top", "modify", named + ":rwx", Map.of());
        assertEquals("user::rw-,group::r--,other::---," + named + ":rwx", acl("top/sub1/a.txt"));

        ExtractableResponse<Response> removed = recursive("top", "remove", named + ",default:user,default:group,"
                + "default:other", Map.of());
        assertEquals(3, removed.jsonPath().getInt("directoriesSuccessful"));
        assertEquals(4, removed.jsonPath().getInt("filesSuccessful"));
        assertEquals("user::rwx,group::r-x,other::---", acl("top/sub1"));
        assertEquals("user::rw-,group::r--,other::---", acl("top/sub1/a.txt"));
    }

    @Test
    void batchesOfMaxRecordsAreChainedByTheContinuationToken() {
        standardTree();
        int directories = 0;
        int files = 0;
        int calls = 0;
        String continuation = null;
        do {
            Map<String, Object> query = continuation == null ? Map.of("maxRecords", 2)
                    : Map.of("maxRecords", 2, "continuation", continuation);
            ExtractableResponse<Response> batch = recursive("top", "set", ACL, query);
            assertEquals(true, batch.jsonPath().getInt("directoriesSuccessful")
                    + batch.jsonPath().getInt("filesSuccessful") <= 2);
            directories += batch.jsonPath().getInt("directoriesSuccessful");
            files += batch.jsonPath().getInt("filesSuccessful");
            continuation = batch.header("x-ms-continuation");
            calls++;
        } while (continuation != null && calls < 10);

        assertEquals(3, directories);
        assertEquals(4, files);
        assertEquals(4, calls);
        assertEquals(ACL, acl("top/d.txt"));
    }

    @Test
    void aMissingPathIsNotFound() {
        standardTree();
        dfs().header("x-ms-acl", ACL).patch("/fs/missing?action=setAccessControlRecursive&mode=set")
                .then().statusCode(404).header("x-ms-error-code", "PathNotFound")
                .body("error.code", equalTo("PathNotFound"));
    }

    @Test
    void aModeOtherThanSetModifyOrRemoveIsRefused() {
        standardTree();
        dfs().header("x-ms-acl", ACL).patch("/fs/top?action=setAccessControlRecursive&mode=replace")
                .then().statusCode(400).header("x-ms-error-code", "InvalidQueryParameterValue");
        dfs().header("x-ms-acl", ACL).patch("/fs/top?action=setAccessControlRecursive")
                .then().statusCode(400).header("x-ms-error-code", "InvalidQueryParameterValue");
        assertEquals("user::rwx,group::r-x,other::---", acl("top"));
    }

    @Test
    void aFlatNamespaceAccountHasNoAccessControl() {
        given().put("/flataccount/fs?restype=container").then().statusCode(201);
        given().header("Host", "flataccount.dfs.core.windows.net").header("x-ms-acl", ACL)
                .patch("/fs/dir?action=setAccessControlRecursive&mode=set")
                .then().statusCode(400).header("x-ms-error-code", "HierarchicalNamespaceNotEnabled");
    }
}
