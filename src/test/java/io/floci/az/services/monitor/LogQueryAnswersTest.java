package io.floci.az.services.monitor;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.emptyString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;

/**
 * The Log Analytics query API's answers that are not a result table, as Azure Monitor's "Common API errors" list
 * them: a query syntax error is a JSON {@code 400 BadArgumentError}, a workspace with no data answers {@code 204}, a
 * POST without its JSON body or {@code Content-Type} an empty {@code 200}, and a path that does not exist
 * {@code 404 PathNotFoundError}.
 */
@QuarkusTest
class LogQueryAnswersTest {

    private static final String API = "?api-version=2023-09-01";
    private static final String RG = "/subscriptions/sub-query-answers/resourceGroups/rg-query-answers";
    private static final String WORKSPACES = RG + "/providers/Microsoft.OperationalInsights/workspaces/";
    private static final String STREAM = "Custom-Answers_CL";
    private static final String QUERY = "/v1/workspaces/{workspaceId}/query";

    @BeforeEach
    void reset() {
        given().post("/_floci/state/reset").then().statusCode(200);
    }

    @Test
    void aQueryThatCannotRunAnswersBadArgumentErrorWithASyntaxErrorInJson() {
        String customerId = createWorkspace("ws-syntax");
        ingest("ws-syntax", "dcr-syntax", "a row");

        given().contentType(ContentType.JSON)
            .body(Map.of("query", STREAM + " | where TimeGenerated > ago(99999999999d)"))
            .when().post(QUERY, customerId)
            .then().statusCode(400)
            .contentType(ContentType.JSON)
            .body("error.code", equalTo("BadArgumentError"))
            .body("error.message", equalTo("The request had some invalid properties"))
            .body("error.innererror.code", equalTo("SyntaxError"))
            .body("error.innererror.message", equalTo("Syntax Error"));
    }

    @Test
    void aWorkspaceWithNoDataAnswers204UntilItHasDataInAnyTable() {
        String customerId = createWorkspace("ws-empty");

        given().contentType(ContentType.JSON).body(Map.of("query", STREAM + " | project Message"))
            .when().post(QUERY, customerId)
            .then().statusCode(204)
            .body(is(emptyString()));

        ingest("ws-empty", "dcr-empty", "a row");

        given().contentType(ContentType.JSON).body(Map.of("query", "Custom-Elsewhere_CL | project Message"))
            .when().post(QUERY, customerId)
            .then().statusCode(200)
            .body("tables[0].rows", hasSize(0));
    }

    @Test
    void aPostWithoutABodyAnswersAnEmpty200() {
        String customerId = createWorkspace("ws-no-body");
        ingest("ws-no-body", "dcr-no-body", "a row");

        given().contentType(ContentType.JSON)
            .when().post(QUERY, customerId)
            .then().statusCode(200)
            .body(is(emptyString()));
    }

    @Test
    void aPostWithoutAJsonContentTypeAnswersAnEmpty200() {
        String customerId = createWorkspace("ws-no-type");
        ingest("ws-no-type", "dcr-no-type", "a row");

        given().contentType(ContentType.TEXT).body("{\"query\":\"" + STREAM + " | project Message\"}")
            .when().post(QUERY, customerId)
            .then().statusCode(200)
            .body(is(emptyString()));
    }

    @Test
    void aPathThatIsNotTheQueryAnswersPathNotFoundError() {
        String customerId = createWorkspace("ws-path");

        given().contentType(ContentType.JSON).body(Map.of("query", STREAM))
            .when().post("/v1/workspaces/{workspaceId}/quer", customerId)
            .then().statusCode(404)
            .contentType(ContentType.JSON)
            .body("error.code", equalTo("PathNotFoundError"))
            .body("error.message", equalTo("The requested path does not exist"));
    }

    private static String createWorkspace(String name) {
        return given().contentType(ContentType.JSON).body(Map.of("location", "eastus"))
            .when().put(WORKSPACES + name + API)
            .then().statusCode(anyOf(is(200), is(201)))
            .extract().path("properties.customerId");
    }

    private static void ingest(String workspace, String rule, String message) {
        String immutableId = given().contentType(ContentType.JSON)
            .body(Map.of("location", "eastus", "properties", Map.of("destinations", Map.of("logAnalytics",
                List.of(Map.of("name", "la", "workspaceResourceId", WORKSPACES + workspace))))))
            .when().put(RG + "/providers/Microsoft.Insights/dataCollectionRules/" + rule + "?api-version=2023-03-11")
            .then().statusCode(201)
            .extract().path("properties.immutableId");
        given().contentType(ContentType.JSON).body(List.of(Map.of("Message", message)))
            .when().post("/dataCollectionRules/{dcr}/streams/{stream}", immutableId, STREAM)
            .then().statusCode(204);
    }
}
