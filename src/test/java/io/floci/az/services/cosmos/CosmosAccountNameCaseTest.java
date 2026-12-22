package io.floci.az.services.cosmos;

import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;

/**
 * Account names are case-insensitive, and an account's endpoint is a host name, which DNS reads case-insensitively:
 * a path naming the account in another case reaches the same databases.
 */
@QuarkusTest
class CosmosAccountNameCaseTest {

    @BeforeEach
    void reset() {
        given().when().post("/_floci/state/reset").then().statusCode(200);
    }

    @Test
    void anAccountNamedInAnotherCaseServesTheSameDatabases() {
        given().contentType("application/json").body("{\"id\":\"shop\"}")
                .when().post("/CaseAcct-cosmos/dbs").then().statusCode(201);

        given().when().get("/caseacct-cosmos/dbs/shop")
                .then().statusCode(200)
                .body("id", is("shop"));
        given().when().get("/CASEACCT-cosmos/dbs")
                .then().statusCode(200)
                .body("Databases", hasSize(1));
    }
}
