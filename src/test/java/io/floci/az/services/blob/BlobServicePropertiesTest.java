package io.floci.az.services.blob;

import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.emptyString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasKey;
import static org.hamcrest.Matchers.not;

@QuarkusTest
@DisplayName("Blob service properties: one setting, kept whole, read and written by the data plane and ARM")
class BlobServicePropertiesTest {

    private static final String API = "?api-version=2025-08-01";
    private static final String ACCOUNT_BODY =
        "{\"location\":\"eastus\",\"kind\":\"StorageV2\",\"sku\":{\"name\":\"Standard_LRS\"}}";
    private static final String PROPERTIES = "/{account}?restype=service&comp=properties";

    /** Every root element of a version 2019-12-12 Set Blob Service Properties body. */
    private static final String FULL_BODY = "<?xml version=\"1.0\" encoding=\"utf-8\"?><StorageServiceProperties>"
        + "<Logging><Version>1.0</Version><Delete>true</Delete><Read>false</Read><Write>true</Write>"
        + "<RetentionPolicy><Enabled>true</Enabled><Days>5</Days></RetentionPolicy></Logging>"
        + "<HourMetrics><Version>1.0</Version><Enabled>true</Enabled><IncludeAPIs>true</IncludeAPIs>"
        + "<RetentionPolicy><Enabled>true</Enabled><Days>7</Days></RetentionPolicy></HourMetrics>"
        + "<MinuteMetrics><Version>1.0</Version><Enabled>false</Enabled>"
        + "<RetentionPolicy><Enabled>false</Enabled></RetentionPolicy></MinuteMetrics>"
        + "<Cors><CorsRule><AllowedOrigins>https://a.example,https://b.example</AllowedOrigins>"
        + "<AllowedMethods>GET,PUT</AllowedMethods><MaxAgeInSeconds>600</MaxAgeInSeconds>"
        + "<ExposedHeaders>x-ms-meta-*</ExposedHeaders><AllowedHeaders>x-ms-meta-data*,x-ms-version</AllowedHeaders>"
        + "</CorsRule><CorsRule><AllowedOrigins>*</AllowedOrigins><AllowedMethods>HEAD</AllowedMethods>"
        + "<MaxAgeInSeconds>0</MaxAgeInSeconds><ExposedHeaders></ExposedHeaders><AllowedHeaders></AllowedHeaders>"
        + "</CorsRule></Cors>"
        + "<DefaultServiceVersion>2021-08-06</DefaultServiceVersion>"
        + "<DeleteRetentionPolicy><Enabled>true</Enabled><Days>14</Days></DeleteRetentionPolicy>"
        + "<StaticWebsite><Enabled>true</Enabled><IndexDocument>index.html</IndexDocument>"
        + "<ErrorDocument404Path>error/404.html</ErrorDocument404Path></StaticWebsite>"
        + "</StorageServiceProperties>";

    @BeforeEach
    void reset() {
        given().post("/_floci/state/reset").then().statusCode(200);
    }

    private static String account(String name) {
        return "/subscriptions/sub-bsp/resourceGroups/rg-bsp/providers/Microsoft.Storage/storageAccounts/" + name;
    }

    private static String blobService(String name) {
        return account(name) + "/blobServices/default" + API;
    }

    private static void createAccount(String name) {
        given().contentType("application/json").body(ACCOUNT_BODY).when().put(account(name) + API)
            .then().statusCode(200);
    }

    private static void setProperties(String account, String body) {
        given().contentType("application/xml").body(body).when().put(PROPERTIES, account).then().statusCode(202);
    }

    @Test
    void getAnswersAzuresDefaultsBeforeAnythingIsSet() {
        given().when().get(PROPERTIES, "defaultsa")
            .then().statusCode(200)
            .body("StorageServiceProperties.Logging.Read", equalTo("false"))
            .body("StorageServiceProperties.HourMetrics.Enabled", equalTo("false"))
            .body("StorageServiceProperties.Cors", emptyString())
            .body("StorageServiceProperties.DeleteRetentionPolicy.Enabled", equalTo("false"))
            .body("StorageServiceProperties.StaticWebsite.Enabled", equalTo("false"))
            .body(not(containsString("DefaultServiceVersion")));
    }

    @Test
    void everyElementSetOnTheDataPlaneIsReadBackByGet() {
        setProperties("fullsa", FULL_BODY);

        given().when().get(PROPERTIES, "fullsa")
            .then().statusCode(200)
            .body("StorageServiceProperties.Logging.Delete", equalTo("true"))
            .body("StorageServiceProperties.Logging.Write", equalTo("true"))
            .body("StorageServiceProperties.Logging.RetentionPolicy.Days", equalTo("5"))
            .body("StorageServiceProperties.HourMetrics.Enabled", equalTo("true"))
            .body("StorageServiceProperties.HourMetrics.IncludeAPIs", equalTo("true"))
            .body("StorageServiceProperties.HourMetrics.RetentionPolicy.Days", equalTo("7"))
            .body("StorageServiceProperties.MinuteMetrics.Enabled", equalTo("false"))
            .body("StorageServiceProperties.Cors.CorsRule.size()", equalTo(2))
            .body("StorageServiceProperties.Cors.CorsRule[0].AllowedOrigins",
                equalTo("https://a.example,https://b.example"))
            .body("StorageServiceProperties.Cors.CorsRule[0].AllowedMethods", equalTo("GET,PUT"))
            .body("StorageServiceProperties.Cors.CorsRule[0].MaxAgeInSeconds", equalTo("600"))
            .body("StorageServiceProperties.Cors.CorsRule[0].ExposedHeaders", equalTo("x-ms-meta-*"))
            .body("StorageServiceProperties.Cors.CorsRule[0].AllowedHeaders", equalTo("x-ms-meta-data*,x-ms-version"))
            .body("StorageServiceProperties.Cors.CorsRule[1].AllowedOrigins", equalTo("*"))
            .body("StorageServiceProperties.DefaultServiceVersion", equalTo("2021-08-06"))
            .body("StorageServiceProperties.DeleteRetentionPolicy.Enabled", equalTo("true"))
            .body("StorageServiceProperties.DeleteRetentionPolicy.Days", equalTo("14"))
            .body("StorageServiceProperties.StaticWebsite.Enabled", equalTo("true"))
            .body("StorageServiceProperties.StaticWebsite.IndexDocument", equalTo("index.html"))
            .body("StorageServiceProperties.StaticWebsite.ErrorDocument404Path", equalTo("error/404.html"));
    }

    @Test
    void aRootElementLeftOutKeepsItsSettingAndAnEmptyCorsDeletesTheRules() {
        setProperties("partialsa", FULL_BODY);
        setProperties("partialsa", "<StorageServiceProperties><Logging><Version>1.0</Version><Delete>false</Delete>"
            + "<Read>true</Read><Write>false</Write><RetentionPolicy><Enabled>false</Enabled></RetentionPolicy>"
            + "</Logging></StorageServiceProperties>");

        given().when().get(PROPERTIES, "partialsa")
            .then().statusCode(200)
            .body("StorageServiceProperties.Logging.Read", equalTo("true"))
            .body("StorageServiceProperties.Cors.CorsRule.size()", equalTo(2))
            .body("StorageServiceProperties.DeleteRetentionPolicy.Days", equalTo("14"))
            .body("StorageServiceProperties.DefaultServiceVersion", equalTo("2021-08-06"));

        setProperties("partialsa", "<StorageServiceProperties><Cors/></StorageServiceProperties>");
        given().when().get(PROPERTIES, "partialsa")
            .then().statusCode(200)
            .body("StorageServiceProperties.Cors", emptyString())
            .body("StorageServiceProperties.StaticWebsite.Enabled", equalTo("true"));
    }

    @Test
    void whatTheDataPlaneSetsIsWhatArmReads() {
        createAccount("toarmsa");
        setProperties("toarmsa", FULL_BODY);

        given().when().get(blobService("toarmsa"))
            .then().statusCode(200)
            .body("properties.cors.corsRules[0].allowedOrigins", equalTo(List.of("https://a.example", "https://b.example")))
            .body("properties.cors.corsRules[0].allowedMethods", equalTo(List.of("GET", "PUT")))
            .body("properties.cors.corsRules[0].maxAgeInSeconds", equalTo(600))
            .body("properties.cors.corsRules[1].exposedHeaders", equalTo(List.of()))
            .body("properties.defaultServiceVersion", equalTo("2021-08-06"))
            .body("properties.deleteRetentionPolicy", equalTo(Map.of("enabled", true, "days", 14)))
            .body("properties.staticWebsite.enabled", equalTo(true))
            .body("properties.staticWebsite.indexDocument", equalTo("index.html"))
            .body("properties", not(hasKey("Logging")))
            .body("properties", not(hasKey("logging")));
    }

    @Test
    void whatArmSetsIsWhatTheDataPlaneReads() {
        createAccount("fromarmsa");
        given().contentType("application/json").body("{\"properties\":{"
                + "\"cors\":{\"corsRules\":[{\"allowedHeaders\":[\"*\"],\"allowedOrigins\":[\"https://example.com\"],"
                + "\"allowedMethods\":[\"GET\",\"PUT\"],\"exposedHeaders\":[\"*\"],\"maxAgeInSeconds\":3600}]},"
                + "\"defaultServiceVersion\":\"2020-10-02\","
                + "\"deleteRetentionPolicy\":{\"enabled\":true,\"allowPermanentDelete\":false,\"days\":7},"
                + "\"staticWebsite\":{\"enabled\":true,\"indexDocument\":\"home.html\"},"
                + "\"isVersioningEnabled\":true}}")
            .when().put(blobService("fromarmsa")).then().statusCode(200);

        given().when().get(PROPERTIES, "fromarmsa")
            .then().statusCode(200)
            .body("StorageServiceProperties.Cors.CorsRule.AllowedOrigins", equalTo("https://example.com"))
            .body("StorageServiceProperties.Cors.CorsRule.AllowedMethods", equalTo("GET,PUT"))
            .body("StorageServiceProperties.Cors.CorsRule.MaxAgeInSeconds", equalTo("3600"))
            .body("StorageServiceProperties.Cors.CorsRule.AllowedHeaders", equalTo("*"))
            .body("StorageServiceProperties.DefaultServiceVersion", equalTo("2020-10-02"))
            .body("StorageServiceProperties.DeleteRetentionPolicy.Enabled", equalTo("true"))
            .body("StorageServiceProperties.DeleteRetentionPolicy.Days", equalTo("7"))
            .body("StorageServiceProperties.DeleteRetentionPolicy.AllowPermanentDelete", equalTo("false"))
            .body("StorageServiceProperties.StaticWebsite.IndexDocument", equalTo("home.html"));
    }

    @Test
    void anArmPutKeepsTheAnalyticsSettingsItHasNoPropertyFor() {
        createAccount("analyticssa");
        setProperties("analyticssa", FULL_BODY);

        given().contentType("application/json").body("{\"properties\":{\"isVersioningEnabled\":true}}")
            .when().put(blobService("analyticssa")).then().statusCode(200);

        given().when().get(PROPERTIES, "analyticssa")
            .then().statusCode(200)
            .body("StorageServiceProperties.Logging.Delete", equalTo("true"))
            .body("StorageServiceProperties.HourMetrics.Enabled", equalTo("true"))
            .body("StorageServiceProperties.Cors", emptyString())
            .body(not(containsString("DefaultServiceVersion")));
    }

    @Test
    void aMalformedBodyIsRefusedAndChangesNothing() {
        setProperties("badsa", FULL_BODY);

        given().contentType("application/xml").body("<StorageServiceProperties><Cors>")
            .when().put(PROPERTIES, "badsa")
            .then().statusCode(400)
            .body("Error.Code", equalTo("InvalidXmlDocument"));
        given().contentType("application/xml").body("<StorageServiceProperties><DeleteRetentionPolicy>"
                + "<Enabled>true</Enabled><Days>two</Days></DeleteRetentionPolicy></StorageServiceProperties>")
            .when().put(PROPERTIES, "badsa")
            .then().statusCode(400)
            .body("Error.Code", equalTo("InvalidXmlNodeValue"));

        given().when().get(PROPERTIES, "badsa")
            .then().statusCode(200)
            .body("StorageServiceProperties.DeleteRetentionPolicy.Days", equalTo("14"))
            .body("StorageServiceProperties.Cors.CorsRule.size()", equalTo(2));
    }

    @Test
    void deletingTheAccountTakesItsPropertiesWithIt() {
        createAccount("gonepropsa");
        setProperties("gonepropsa", FULL_BODY);

        given().when().delete(account("gonepropsa") + API).then().statusCode(200);
        createAccount("gonepropsa");

        given().when().get(PROPERTIES, "gonepropsa")
            .then().statusCode(200)
            .body("StorageServiceProperties.Logging.Delete", equalTo("false"))
            .body("StorageServiceProperties.Cors", emptyString());
        given().when().get(blobService("gonepropsa"))
            .then().statusCode(200).body("properties", equalTo(Map.of()));
    }
}
