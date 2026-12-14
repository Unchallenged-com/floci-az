package io.floci.az.services.graph;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.*;

/** {@code GET v1.0/servicePrincipals/{id}} and {@code servicePrincipals(appId='...')}, as Graph answers them. */
@QuarkusTest
class GraphServicePrincipalReadTest {

    private static final String TENANT = "00000000-0000-0000-0000-000000000002";

    private String applicationId;
    private String appId;
    private String id;

    @BeforeEach
    void registerAnApp() {
        Response app = given().contentType("application/json").body(Map.of("displayName", "read-principal"))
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

    @Test
    void aServicePrincipalIsReadWithGraphsDefaultProperties() {
        given().when().get("/v1.0/servicePrincipals/" + id).then().statusCode(200)
                .body("'@odata.context'", is("https://graph.microsoft.com/v1.0/$metadata#servicePrincipals/$entity"))
                .body("id", is(id))
                .body("deletedDateTime", nullValue())
                .body("accountEnabled", is(true))
                .body("appDisplayName", is("read-principal"))
                .body("appId", is(appId))
                .body("appOwnerOrganizationId", is(TENANT))
                .body("appRoleAssignmentRequired", is(false))
                .body("displayName", is("read-principal"))
                .body("servicePrincipalNames", contains(appId))
                .body("servicePrincipalType", is("Application"))
                .body("signInAudience", is("AzureADMyOrg"))
                .body("info.logoUrl", nullValue())
                .body("keyCredentials", empty())
                .body("passwordCredentials", empty())
                .body("verifiedPublisher.verifiedPublisherId", nullValue())
                .body("$", hasKey("alternativeNames"))
                .body("$", hasKey("tokenEncryptionKeyId"));
    }

    @Test
    void aDisabledServicePrincipalReadsAccountEnabledFalseByObjectIdAndAppId() {
        given().contentType("application/json").body(Map.of("accountEnabled", false))
                .when().patch("/v1.0/servicePrincipals/" + id).then().statusCode(204);

        given().when().get("/v1.0/servicePrincipals/" + id).then().statusCode(200).body("accountEnabled", is(false));
        given().when().get("/v1.0/servicePrincipals(appId='" + appId + "')").then().statusCode(200)
                .body("id", is(id)).body("accountEnabled", is(false));
    }

    @Test
    void anUnknownServicePrincipalIsNotFound() {
        String unknown = UUID.randomUUID().toString();
        for (String path : List.of("servicePrincipals/" + unknown, "servicePrincipals(appId='" + unknown + "')")) {
            given().when().get("/v1.0/" + path).then().statusCode(404)
                    .body("error.code", is("Request_ResourceNotFound"));
        }
    }
}
