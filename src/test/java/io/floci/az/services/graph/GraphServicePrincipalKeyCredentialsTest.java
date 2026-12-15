package io.floci.az.services.graph;

import io.floci.az.testing.ClientCertificate;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.*;

/**
 * A service principal's certificates through Graph: {@code keyCredentials} written by an update, and the
 * {@code addKey} and {@code removeKey} actions with their proof of possession, by object id and by appId.
 */
@QuarkusTest
class GraphServicePrincipalKeyCredentialsTest {

    private static final ClientCertificate CURRENT =
            ClientCertificate.create("C=AU, ST=Some-State, O=Internet Widgits Pty Ltd");
    private static final ClientCertificate NEXT = ClientCertificate.create("CN=next-certificate");
    private static final ClientCertificate STRANGER = ClientCertificate.create("CN=stranger");

    private String applicationId;
    private String appId;
    private String id;

    @BeforeEach
    void registerAnApp() {
        Response app = given().contentType("application/json").body(Map.of("displayName", "certificate-principal"))
                .when().post("/v1.0/applications").then().statusCode(201).extract().response();
        applicationId = app.path("id");
        appId = app.path("appId");
        id = given().queryParam("$filter", "appId eq '" + appId + "'").when().get("/v1.0/servicePrincipals")
                .then().statusCode(200).extract().path("value[0].id");
    }

    @AfterEach
    void removeIt() {
        given().when().delete("/v1.0/applications/" + applicationId).then().statusCode(204);
    }

    private static Map<String, Object> certificate(ClientCertificate certificate) {
        Map<String, Object> credential = new LinkedHashMap<>();
        credential.put("type", "AsymmetricX509Cert");
        credential.put("usage", "Verify");
        credential.put("key", certificate.key());
        return credential;
    }

    private void patchKeys(List<?> keyCredentials) {
        given().contentType("application/json").body(Map.of("keyCredentials", keyCredentials))
                .when().patch("/v1.0/servicePrincipals/" + id).then().statusCode(204);
    }

    private Response action(String path, String action, Map<String, Object> body) {
        return given().contentType("application/json").body(body).when().post("/v1.0/" + path + "/" + action);
    }

    private Map<String, Object> addKeyBody(ClientCertificate certificate, String proof) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("keyCredential", certificate(certificate));
        body.put("passwordCredential", null);
        body.put("proof", proof);
        return body;
    }

    @Test
    void aCertificateWrittenByAnUpdateGetsItsThumbprintSubjectAndDatesWithoutItsKey() {
        patchKeys(List.of(certificate(CURRENT)));

        given().when().get("/v1.0/servicePrincipals/" + id).then().statusCode(200)
                .body("keyCredentials", hasSize(1))
                .body("keyCredentials[0].customKeyIdentifier", is(CURRENT.thumbprint()))
                .body("keyCredentials[0].displayName", is("O=Internet Widgits Pty Ltd, S=Some-State, C=AU"))
                .body("keyCredentials[0].key", nullValue())
                .body("keyCredentials[0].keyId", matchesPattern("[0-9a-f-]{36}"))
                .body("keyCredentials[0].type", is("AsymmetricX509Cert"))
                .body("keyCredentials[0].usage", is("Verify"))
                .body("keyCredentials[0].startDateTime", is(CURRENT.certificate().getNotBefore().toInstant().toString()))
                .body("keyCredentials[0].endDateTime", notNullValue());
        given().when().get("/v1.0/applications/" + applicationId).then().body("keyCredentials", empty());
    }

    @Test
    void theKeyIsAnsweredOnlyToASelectOfKeyCredentials() {
        patchKeys(List.of(certificate(CURRENT)));

        given().queryParam("$select", "id,appId,keyCredentials").when().get("/v1.0/servicePrincipals/" + id).then()
                .statusCode(200)
                .body("'@odata.context'", endsWith("$metadata#servicePrincipals(id,appId,keyCredentials)/$entity"))
                .body("id", is(id))
                .body("appId", is(appId))
                .body("keyCredentials[0].key", is(CURRENT.key()))
                .body("$", not(hasKey("displayName")));
    }

    @Test
    void aCertificateWrittenBackWithoutItsKeyIsKeptAndAKeyThatIsNotACertificateRefused() {
        patchKeys(List.of(certificate(CURRENT)));
        Map<String, Object> read = given().when().get("/v1.0/servicePrincipals/" + id).then().extract()
                .path("keyCredentials[0]");

        patchKeys(List.of(read, certificate(NEXT)));
        given().queryParam("$select", "keyCredentials").when().get("/v1.0/servicePrincipals/" + id).then()
                .body("keyCredentials.key", contains(CURRENT.key(), NEXT.key()));

        Map<String, Object> notACertificate = certificate(STRANGER);
        notACertificate.put("key", "bm90IGEgY2VydGlmaWNhdGU=");
        given().contentType("application/json").body(Map.of("keyCredentials", List.of(notACertificate)))
                .when().patch("/v1.0/servicePrincipals/" + id).then().statusCode(400)
                .body("error.code", is("Request_BadRequest"));
    }

    @Test
    void addKeyWithAProofFromTheCurrentCertificateAddsTheNextOne() {
        patchKeys(List.of(certificate(CURRENT)));

        action("servicePrincipals/" + id, "addKey", addKeyBody(NEXT, CURRENT.proof(id))).then().statusCode(200)
                .body("'@odata.context'", endsWith("$metadata#microsoft.graph.keyCredential"))
                .body("customKeyIdentifier", is(NEXT.thumbprint()))
                .body("displayName", is("CN=next-certificate"))
                .body("key", nullValue())
                .body("keyId", matchesPattern("[0-9a-f-]{36}"));
        given().when().get("/v1.0/servicePrincipals(appId='" + appId + "')").then()
                .body("keyCredentials.customKeyIdentifier", contains(CURRENT.thumbprint(), NEXT.thumbprint()));
    }

    @Test
    void addKeyByAppIdTakesAProofIssuedByThePrincipalsObjectId() {
        patchKeys(List.of(certificate(CURRENT)));
        String byAppId = "servicePrincipals(appId='" + appId + "')";

        action(byAppId, "addKey", addKeyBody(NEXT, CURRENT.proof(appId))).then().statusCode(401)
                .body("error.code", is("Authentication_MissingOrMalformed"));
        action(byAppId, "addKey", addKeyBody(NEXT, CURRENT.proof(applicationId))).then().statusCode(401);
        action(byAppId, "addKey", addKeyBody(NEXT, CURRENT.proof(id))).then().statusCode(200);
    }

    @Test
    void addKeyIsRefusedWithoutAProofOfACurrentCertificateOfThePrincipal() {
        action("servicePrincipals/" + id, "addKey", addKeyBody(NEXT, CURRENT.proof(id))).then().statusCode(401)
                .body("error.code", is("Authentication_MissingOrMalformed"));

        given().contentType("application/json")
                .body(Map.of("keyCredentials", List.of(certificate(CURRENT))))
                .when().patch("/v1.0/applications/" + applicationId).then().statusCode(204);
        action("servicePrincipals/" + id, "addKey", addKeyBody(NEXT, CURRENT.proof(id))).then().statusCode(401);

        patchKeys(List.of(certificate(CURRENT)));
        action("servicePrincipals/" + id, "addKey", addKeyBody(NEXT, STRANGER.proof(id))).then().statusCode(401);
        action("servicePrincipals/" + id, "addKey", addKeyBody(NEXT, null)).then().statusCode(401);
        given().when().get("/v1.0/servicePrincipals/" + id).then().body("keyCredentials", hasSize(1));
    }

    @Test
    void removeKeyWithAProofRemovesTheCertificate() {
        patchKeys(List.of(certificate(CURRENT), certificate(NEXT)));
        String keyId = given().when().get("/v1.0/servicePrincipals/" + id).then().extract()
                .path("keyCredentials[0].keyId");
        String byAppId = "servicePrincipals(appId='" + appId + "')";

        action(byAppId, "removeKey", Map.of("keyId", keyId, "proof", STRANGER.proof(id))).then().statusCode(401)
                .body("error.code", is("Authentication_MissingOrMalformed"));
        action(byAppId, "removeKey", Map.of("keyId", keyId, "proof", NEXT.proof(id))).then().statusCode(204)
                .body(emptyString());
        given().when().get("/v1.0/servicePrincipals/" + id).then()
                .body("keyCredentials.customKeyIdentifier", contains(NEXT.thumbprint()));
        action("servicePrincipals/" + id, "removeKey", Map.of("keyId", keyId, "proof", NEXT.proof(id))).then()
                .statusCode(404).body("error.code", is("Request_ResourceNotFound"));
    }
}
