package io.floci.az.services;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.ValidatableResponse;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;

@QuarkusTest
class BlobServiceSasTest {
    private static final String KEY = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";
    private static final String BASE = "/devstoreaccount1/service-sas";
    private static final String DFS = "devstoreaccount1.dfs.core.windows.net";

    @BeforeEach
    void setup() {
        given().post("/_floci/state/reset").then().statusCode(200);
        given().put(BASE + "?restype=container").then().statusCode(201);
        given().header("x-ms-blob-type", "BlockBlob").body("original")
                .put(BASE + "/file").then().statusCode(201);
    }

    @Test
    void serviceSasReadsAndCreatesBlobsAcrossSigningVersions() throws Exception {
        for (String version : new String[] {"2018-11-09", "2020-02-10", "2020-12-06", "2026-04-06"}) {
            given().queryParams(sas("r", "b", "file", version)).get(BASE + "/file")
                    .then().statusCode(200).body(equalTo("original"));
            given().queryParams(sas("cw", "b", version, version))
                    .header("x-ms-blob-type", "BlockBlob").body("uploaded")
                    .put(BASE + "/" + version).then().statusCode(201);
        }
    }

    @Test
    void serviceSasOverridesResponseHeadersOnRead() throws Exception {
        var sas = sas("r", "b", "file", "2020-12-06", Map.of(
                "rscc", "no-store",
                "rscd", "attachment; filename=\"report.txt\"",
                "rsce", "identity",
                "rscl", "fr",
                "rsct", "text/csv"));
        for (var response : List.of(
                given().queryParams(sas).get(BASE + "/file"),
                given().queryParams(sas).head(BASE + "/file"))) {
            response.then().statusCode(200)
                    .header("Cache-Control", "no-store")
                    .header("Content-Disposition", "attachment; filename=\"report.txt\"")
                    .header("Content-Encoding", "identity")
                    .header("Content-Language", "fr")
                    .header("Content-Type", Matchers.startsWith("text/csv"));
        }

        given().queryParams(sas("r", "b", "file", "2020-12-06")).get(BASE + "/file")
                .then().statusCode(200).header("Content-Disposition", Matchers.nullValue());
    }

    @Test
    void serviceSasOverridesReplaceStoredResponseHeaders() throws Exception {
        given().header("x-ms-blob-type", "BlockBlob")
                .header("x-ms-blob-cache-control", "max-age=60")
                .header("x-ms-blob-content-disposition", "inline")
                .header("x-ms-blob-content-encoding", "br")
                .header("x-ms-blob-content-language", "en")
                .body("original").put(BASE + "/file").then().statusCode(201);
        var sas = sas("r", "b", "file", "2020-12-06", Map.of(
                "rscc", "no-store",
                "rscd", "attachment; filename=\"report.txt\"",
                "rsce", "identity",
                "rscl", "fr"));
        for (var response : List.of(
                given().queryParams(sas).get(BASE + "/file"),
                given().queryParams(sas).head(BASE + "/file"))) {
            response.then().statusCode(200)
                    .header("Cache-Control", "no-store")
                    .header("Content-Disposition", "attachment; filename=\"report.txt\"")
                    .header("Content-Encoding", "identity")
                    .header("Content-Language", "fr");
        }

        given().queryParams(sas("r", "b", "file", "2020-12-06")).head(BASE + "/file")
                .then().statusCode(200)
                .header("Cache-Control", "max-age=60")
                .header("Content-Disposition", "inline")
                .header("Content-Encoding", "br")
                .header("Content-Language", "en");
    }

    @Test
    void containerSasReadsChildrenAndLists() throws Exception {
        var sas = sas("rl", "c", null, "2020-12-06");
        given().queryParams(sas).get(BASE + "/file").then().statusCode(200);
        given().queryParams(sas).queryParam("restype", "container").queryParam("comp", "list")
                .get(BASE).then().statusCode(200);
    }

    @Test
    void rejectsWrongSignatureResourceAndPermissions() throws Exception {
        var sas = sas("r", "b", "file", "2020-12-06");
        given().queryParams(sas).get(BASE + "/another").then().statusCode(403);
        given().queryParams(sas).body("overwrite").put(BASE + "/file").then()
                .statusCode(403).header("x-ms-error-code", "AuthorizationPermissionMismatch");
        sas.put("sig", "invalid");
        given().queryParams(sas).get(BASE + "/file").then().statusCode(403);
    }

    @Test
    void directoryServiceSasScopesDescendantsAndListing() throws Exception {
        for (String path : new String[] {"dir/file", "dir/sub/leaf", "sibling/file", "directory/file"}) {
            given().header("x-ms-blob-type", "BlockBlob").body(path)
                    .put(BASE + "/" + path).then().statusCode(201);
        }
        var sas = sas("rl", "d", "dir", "2020-02-10");
        sas.put("sdd", "1");
        for (String path : new String[] {"dir/file", "dir/sub/leaf"}) {
            given().queryParams(sas).get(BASE + "/" + path).then().statusCode(200).body(equalTo(path));
        }
        given().header("Host", "devstoreaccount1.dfs.core.windows.net")
                .queryParams(sas).queryParam("resource", "filesystem").queryParam("recursive", "true")
                .queryParam("directory", "dir").get("/service-sas").then().statusCode(200)
                .body("paths.name", Matchers.containsInAnyOrder("dir/file", "dir/sub/leaf"));
        for (String path : new String[] {"sibling/file", "directory/file", "file"}) {
            given().queryParams(sas).get(BASE + "/" + path).then().statusCode(403);
        }
        given().header("Host", "devstoreaccount1.dfs.core.windows.net")
                .queryParams(sas).queryParam("resource", "filesystem").queryParam("recursive", "true")
                .get("/service-sas").then().statusCode(403);
    }

    @Test
    void directoryServiceSasRequiresDepthAndSupportedVersion() throws Exception {
        var missingDepth = sas("l", "d", "dir", "2020-02-10");
        given().header("Host", "devstoreaccount1.dfs.core.windows.net")
                .queryParams(missingDepth).queryParam("resource", "filesystem")
                .queryParam("directory", "dir").get("/service-sas").then().statusCode(403);
        var oldVersion = sas("l", "d", "dir", "2018-11-09");
        oldVersion.put("sdd", "1");
        given().header("Host", "devstoreaccount1.dfs.core.windows.net")
                .queryParams(oldVersion).queryParam("resource", "filesystem")
                .queryParam("directory", "dir").get("/service-sas").then().statusCode(403);
    }

    @Test
    void dataLakeSetAccessControlTakesThePermissionsAndOwnershipSasPermissions() throws Exception {
        given().header("Host", DFS).queryParam("resource", "file").put("/service-sas/acl-file").then().statusCode(201);

        // Write covers content, properties and metadata, not POSIX permissions or ACLs.
        setAccessControl("acl-file", sas("w", "b", "acl-file", "2020-02-10"), "x-ms-permissions", "0750")
                .statusCode(403).header("x-ms-error-code", "AuthorizationPermissionMismatch");
        setAccessControl("acl-file", sas("p", "b", "acl-file", "2020-02-10"), "x-ms-permissions", "0750").statusCode(200);
        setAccessControl("acl-file", sas("p", "b", "acl-file", "2020-02-10"), "x-ms-acl", "user::rwx,group::r-x,other::---")
                .statusCode(200);

        // Ownership sets the owner and the owning group; Permissions does not.
        setAccessControl("acl-file", sas("p", "b", "acl-file", "2020-02-10"), "x-ms-owner", "new-owner")
                .statusCode(403).header("x-ms-error-code", "AuthorizationPermissionMismatch");
        setAccessControl("acl-file", sas("p", "b", "acl-file", "2020-02-10"), "x-ms-group", "new-group")
                .statusCode(403).header("x-ms-error-code", "AuthorizationPermissionMismatch");
        setAccessControl("acl-file", sas("o", "b", "acl-file", "2020-02-10"), "x-ms-owner", "new-owner").statusCode(200);
        setAccessControl("acl-file", sas("o", "b", "acl-file", "2020-02-10"), "x-ms-group", "new-group").statusCode(200);
        setAccessControl("acl-file", sas("o", "b", "acl-file", "2020-02-10"), "x-ms-acl", "user::rwx,group::rwx,other::---")
                .statusCode(403).header("x-ms-error-code", "AuthorizationPermissionMismatch");

        // A request that changes both needs both.
        given().header("Host", DFS).queryParams(sas("op", "b", "acl-file", "2020-02-10"))
                .queryParam("action", "setAccessControl")
                .header("x-ms-owner", "final-owner").header("x-ms-permissions", "0700")
                .patch("/service-sas/acl-file").then().statusCode(200);
        given().header("Host", DFS).queryParam("action", "getAccessControl").head("/service-sas/acl-file")
                .then().statusCode(200)
                .header("x-ms-owner", "final-owner")
                .header("x-ms-group", "new-group")
                .header("x-ms-permissions", "rwx------");
    }

    @Test
    void dataLakeSetAccessControlRecursiveTakesThePermissionsSasPermission() throws Exception {
        given().header("Host", DFS).queryParam("resource", "directory").put("/service-sas/acl-tree").then()
                .statusCode(201);
        given().header("Host", DFS).queryParam("resource", "file").put("/service-sas/acl-tree/leaf").then()
                .statusCode(201);

        // Set Access Control Recursive sets ACLs only: Permissions, not Write, from version 2020-02-10.
        recursiveAccessControl(sas("w", "c", null, "2020-02-10")).statusCode(403)
                .header("x-ms-error-code", "AuthorizationPermissionMismatch");
        recursiveAccessControl(sas("p", "c", null, "2020-02-10")).statusCode(200)
                .body("directoriesSuccessful", equalTo(1)).body("filesSuccessful", equalTo(1));
        recursiveAccessControl(sas("w", "c", null, "2019-12-12")).statusCode(200);
    }

    private static ValidatableResponse recursiveAccessControl(Map<String, String> sas) {
        return given().header("Host", DFS).queryParams(sas).queryParam("action", "setAccessControlRecursive")
                .queryParam("mode", "set").header("x-ms-acl", "user::rwx,group::r-x,other::---")
                .patch("/service-sas/acl-tree").then();
    }

    @Test
    void dataLakeSetAccessControlKeepsWriteForSasVersionsWithoutPermissionsAndOwnership() throws Exception {
        given().header("Host", DFS).queryParam("resource", "file").put("/service-sas/old-acl").then().statusCode(201);
        // Permissions and Ownership exist from version 2020-02-10; an older SAS has only Write to offer.
        setAccessControl("old-acl", sas("w", "b", "old-acl", "2019-12-12"), "x-ms-permissions", "0750").statusCode(200);
        setAccessControl("old-acl", sas("w", "b", "old-acl", "2019-12-12"), "x-ms-owner", "old-owner").statusCode(200);
    }

    @Test
    void incompleteDelegationTokenCannotFallBackToServiceSigning() throws Exception {
        var sas = sas("r", "b", "file", "2020-12-06");
        sas.put("sktid", "incomplete-delegation");
        given().queryParams(sas).get(BASE + "/file").then().statusCode(403);
    }

    private static ValidatableResponse setAccessControl(String path, Map<String, String> sas, String header,
                                                        String value) {
        return given().header("Host", DFS).queryParams(sas).queryParam("action", "setAccessControl")
                .header(header, value).patch("/service-sas/" + path).then();
    }

    private Map<String, String> sas(String permissions, String resource, String path, String version) throws Exception {
        return sas(permissions, resource, path, version, Map.of());
    }

    private Map<String, String> sas(String permissions, String resource, String path, String version,
                                    Map<String, String> overrides) throws Exception {
        String expiry = Instant.now().plusSeconds(3600).toString();
        String canonical = "/blob/devstoreaccount1/service-sas" + (path == null ? "" : "/" + path);
        String fields = permissions + "\n\n" + expiry + "\n" + canonical + "\n\n\n\n" + version
                + "\n" + resource + "\n";
        if (version.compareTo("2020-12-06") >= 0) {
            fields += "\n";
        }
        fields += "\n" + overrides.getOrDefault("rscc", "") + "\n" + overrides.getOrDefault("rscd", "")
                + "\n" + overrides.getOrDefault("rsce", "") + "\n" + overrides.getOrDefault("rscl", "")
                + "\n" + overrides.getOrDefault("rsct", "");
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(Base64.getDecoder().decode(KEY), "HmacSHA256"));
        var query = new LinkedHashMap<>(Map.of("sv", version, "sp", permissions, "sr", resource, "se", expiry));
        query.putAll(overrides);
        query.put("sig", Base64.getEncoder().encodeToString(mac.doFinal(fields.getBytes(StandardCharsets.UTF_8))));
        return query;
    }
}
