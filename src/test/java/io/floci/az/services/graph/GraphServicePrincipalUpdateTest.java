package io.floci.az.services.graph;

import io.floci.az.services.entra.DirectoryEntitySet;
import io.floci.az.services.entra.DirectoryObject;
import io.floci.az.services.entra.GraphDirectoryStore;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class GraphServicePrincipalUpdateTest {

    private static final String TENANT = "00000000-0000-0000-0000-000000000002";

    private final String appId = UUID.randomUUID().toString();
    private final String app = UUID.randomUUID().toString();
    private final String servicePrincipal = UUID.randomUUID().toString();

    @Inject
    GraphDirectoryStore store;

    @BeforeEach
    void seed() {
        store.put(GraphDirectoryStore.application(TENANT, app, appId, "connector", List.of()));
        store.put(GraphDirectoryStore.servicePrincipal(TENANT, servicePrincipal, appId, "connector"));
    }

    @AfterEach
    void cleanUp() {
        store.delete(TENANT, DirectoryEntitySet.SERVICE_PRINCIPALS, servicePrincipal);
        store.delete(TENANT, DirectoryEntitySet.APPLICATIONS, app);
    }

    private Response patch(String path, Object body) {
        return given().contentType("application/json").body(body).when().patch("/v1.0/" + path);
    }

    private DirectoryObject stored() {
        return store.get(TENANT, DirectoryEntitySet.SERVICE_PRINCIPALS, servicePrincipal).orElseThrow();
    }

    @Test
    void patchByObjectIdDisablesTheServicePrincipal() {
        patch("servicePrincipals/" + servicePrincipal, Map.of("accountEnabled", false))
                .then().statusCode(204).body(emptyString());
        assertFalse(stored().props().path("accountEnabled").asBoolean(true));
    }

    @Test
    void patchByAppIdEnablesItAgainAndKeepsTheOtherProperties() {
        patch("servicePrincipals/" + servicePrincipal, Map.of("accountEnabled", false, "tags", List.of("ops")))
                .then().statusCode(204);
        patch("servicePrincipals(appId='" + appId + "')", Map.of("accountEnabled", true)).then().statusCode(204);
        assertTrue(stored().props().path("accountEnabled").asBoolean(false));
        assertEquals("ops", stored().props().path("tags").get(0).asString());
        assertEquals(appId, stored().text("appId"));
    }

    @Test
    void patchRefusesAccountEnabledThatIsNotABoolean() {
        patch("servicePrincipals/" + servicePrincipal, Map.of("accountEnabled", "false")).then().statusCode(400)
                .body("error.code", is("Request_BadRequest"))
                .body("error.message",
                        is("Invalid value specified for property 'accountEnabled' of resource 'ServicePrincipal'."));
        assertTrue(stored().props().path("accountEnabled").asBoolean(true));
    }

    @Test
    void patchRefusesTheAppIdAndPasswordCredentials() {
        patch("servicePrincipals/" + servicePrincipal, Map.of("appId", UUID.randomUUID().toString()))
                .then().statusCode(400).body("error.code", is("Request_BadRequest"));
        patch("servicePrincipals/" + servicePrincipal, Map.of("passwordCredentials", List.of()))
                .then().statusCode(400).body("error.code", is("Request_BadRequest"));
        assertEquals(appId, stored().text("appId"));
    }

    @Test
    void patchOnAMissingServicePrincipalIsNotFound() {
        patch("servicePrincipals/" + UUID.randomUUID(), Map.of("accountEnabled", false)).then().statusCode(404)
                .body("error.code", is("Request_ResourceNotFound"));
        patch("servicePrincipals(appId='" + UUID.randomUUID() + "')", Map.of("accountEnabled", false))
                .then().statusCode(404);
    }

    @Test
    void discoveryStillAnswersTheServicePrincipal() {
        patch("servicePrincipals/" + servicePrincipal, Map.of("accountEnabled", false)).then().statusCode(204);
        given().queryParam("$filter", "appId eq '" + appId + "'").when().get("/v1.0/servicePrincipals")
                .then().statusCode(200).body("value[0].id", is(servicePrincipal));
    }
}
