package ee.ria.tara

import ee.ria.tara.configuration.ConfigHolder
import ee.ria.tara.model.Client
import ee.ria.tara.testdata.MidAccount
import groovy.transform.NamedParam
import groovy.transform.NamedVariant
import io.qameta.allure.Step
import io.qameta.allure.restassured.AllureRestAssured
import io.restassured.RestAssured
import io.restassured.config.LogConfig
import io.restassured.http.ContentType
import io.restassured.http.Headers
import io.restassured.http.Method
import io.restassured.path.json.JsonPath
import io.restassured.response.Response
import io.restassured.specification.RequestSpecification
import org.json.JSONObject

import static io.restassured.RestAssured.given
import static io.restassured.config.EncoderConfig.encoderConfig

class Requests {

    /**
     * Request with client credentials in a Basic auth header. The header is redacted in the allure report and
     * console logs to keep the client secret out of them.
     */
    static RequestSpecification givenClientBasicAuth(String clientId, String clientSecret) {
        return given()
                .config(RestAssured.config().logConfig(LogConfig.logConfig().blacklistHeader("Authorization")))
                .auth().preemptive().basic(clientId, clientSecret)
    }

    /** Token request with client credentials in a Basic auth header. */
    static Response tokenRequestWithBasicAuth(Flow flow, String clientId, String clientSecret, Map params,
                                              Headers headers = new Headers()) {
        return givenClientBasicAuth(clientId, clientSecret)
                .headers(headers)
                .params(params)
                .urlEncodingEnabled(true)
                .post(flow.openIdServiceConfiguration.getString("token_endpoint"))
    }

    @Step("GET {endpoint}")
    static Response get(String baseUri, String endpoint) {
        return given()
                .urlEncodingEnabled(true)
                .baseUri(baseUri)
                .get(endpoint)
    }

    @Step("Mobile-ID authentication init request")
    static Response startMidAuthentication(Flow flow, MidAccount account) {
        return given()
                .filter(flow.cookieFilter)
                .params([idCode         : account.idCode,
                         telephoneNumber: account.phoneNumber,
                         _csrf          : flow.csrf])
                .cookie("__Host-SESSION", flow.sessionId)
                .log().cookies()
                .urlEncodingEnabled(true)
                .redirects().follow(false)
                .post(flow.loginService.fullMidInitUrl)
    }

    @Step("Mobile-ID response poll request")
    static Response pollMid(Flow flow) {
        return given()
                .filter(flow.cookieFilter)
                .cookie("__Host-SESSION", flow.sessionId)
                .log().cookies()
                .urlEncodingEnabled(true)
                .redirects().follow(false)
                .get(flow.loginService.fullMidPollUrl)
    }

    @Step("Smart-ID response poll request")
    static Response pollSid(Flow flow, String url, Map queryParams = null) {
        if (queryParams != null) {
            return getRequestWithParams(flow, url, queryParams)
        } else {
            return getRequest(flow, url)
        }
    }

    @Step("Follow redirect request")
    static Response followRedirect(Flow flow, String location) {
        return given()
                .filter(flow.cookieFilter)
                .log().cookies()
                .urlEncodingEnabled(true)
                .redirects().follow(false)
                .get(location)
    }

    @Step("Simple get request")
    static Response getRequest(Flow flow, String location) {
        return given()
                .filter(flow.cookieFilter)
                .log().cookies()
                .urlEncodingEnabled(true)
                .baseUri(flow.loginService.baseUrl)
                .redirects().follow(false)
                .get(location)
    }

    @Step("Simple post request with form parameters")
    static Response postRequestWithParams(Flow flow, String location, Map parameters) {
        RequestSpecification request = given()

        // https://github.com/allure-framework/allure-java/issues/1025
        // Workaround: skip request logging in Allure if form params contain non-string values.
        if (parameters.values().stream().anyMatch(value -> !(value instanceof String))) {
            request.noFiltersOfType(AllureRestAssured)
        }

        return request
                .filter(flow.cookieFilter)
                .formParams(parameters)
                .contentType(ContentType.URLENC)
                .urlEncodingEnabled(true)
                .log().cookies()
                .post(location)
    }

    @Step("Login service post request with session id")
    static Response postRequest(Flow flow, String location) {
        return given()
                .filter(flow.cookieFilter)
                .cookie("__Host-SESSION", flow.sessionId)
                .formParam("_csrf", flow.csrf)
                .log().cookies()
                .urlEncodingEnabled(true)
                .redirects().follow(false)
                .post(location)
    }

    @Step("{1} request with session id")
    static Response requestWithType(Flow flow, Method requestType, String location) {
        return given()
                .filter(flow.cookieFilter)
                .formParam("_csrf", flow.csrf)
                .log().cookies()
                .urlEncodingEnabled(true)
                .redirects().follow(false)
                .request(requestType, location)
    }

    // TODO: review after dependency update. Current version does not handle OIDC cookies correctly
    @Step("Follow redirect with cookies request")
    static Response followRedirectWithCookie(Flow flow, String location, Map myCookies) {
        return given()
                .filter(flow.cookieFilter)
                .cookies(myCookies)
                .log().cookies()
                .redirects().follow(false)
                .urlEncodingEnabled(false)
                .get(location)
    }

    @Step("Get request with params")
    static Response getRequestWithParams(Flow flow, String url, Map queryParams) {
        return given()
                .filter(flow.cookieFilter)
                .queryParams(queryParams)
                .log().cookies()
                .redirects().follow(false)
                .urlEncodingEnabled(true)
                .get(url)
    }

    @Step("Download openid service configuration")
    static JsonPath getOpenidConfiguration(String url) {
        return given()
                .get(url)
                .then()
                .statusCode(200)
                .extract().jsonPath()
    }

    @Step("Download openid service JWKS")
    static InputStream getOpenidJwks(String url) {
        return given()
                .get(url)
                .then()
                .statusCode(200)
                .extract().body().asInputStream()
    }

    @Step("Get JWT with basic method")
    static Response webTokenBasicRequest(Flow flow,
                                         String authorizationCode,
                                         Client client = flow.client ?: ClientStore.mockPublic,
                                         Headers headers = new Headers()) {
        return tokenRequestWithBasicAuth(flow, client.clientId, client.secret,
                [grant_type  : "authorization_code",
                 code        : authorizationCode,
                 redirect_uri: client.redirectUri],
                headers)
    }

    @Step("Get token client_secret_post")
    static Response webTokenPostRequest(Flow flow, String authorizationCode) {
        return given()
                // Client secret in form params is redacted by a custom allure template
                .noFiltersOfType(AllureRestAssured)
                .filter(new AllureRestAssured().setRequestTemplate("http-request-client-secret-redacted.ftl"))
                .formParams([grant_type   : "authorization_code",
                             redirect_uri : flow.client.redirectUri,
                             code         : authorizationCode,
                             client_id    : flow.client.clientId,
                             client_secret: flow.client.secret])
                .urlEncodingEnabled(true)
                .post(flow.openIdServiceConfiguration.getString("token_endpoint"))
    }

    @Step("Get token response body")
    static Response getWebTokenResponseBody(Flow flow, Map formParams) {
        return tokenRequestWithBasicAuth(flow, ClientStore.mockPublic.clientId, ClientStore.mockPublic.secret, formParams)
    }

    @Step("Get user info with header parameter")
    static Response getUserInfoWithHeaderParam(Flow flow, Method requestType, Map headers) {
        return given()
                .headers(headers)
                .urlEncodingEnabled(true)
                .request(requestType, flow.openIdServiceConfiguration.getString("userinfo_endpoint"))
    }

    @Step("Get user info with query parameter")
    static Response getUserInfoWithQueryParam(Flow flow, Method requestType, Map queryParams) {
        return given()
                .params(queryParams)
                .urlEncodingEnabled(true)
                .request(requestType, flow.openIdServiceConfiguration.getString("userinfo_endpoint"))
    }

    @Step("Post request with json body")
    static Response postRequestWithJsonBody(Flow flow, String location, JSONObject body) {
        return given()
                .filter(flow.cookieFilter)
                .cookie("__Host-SESSION", flow.sessionId)
                .contentType("application/json")
                .header("X-CSRF-TOKEN", flow.csrf)
                .body(body.toString())
                .urlEncodingEnabled(true)
                .post(location)
                .then()
                .log().cookies()
                .extract().response()
    }

    @Step("Submit device link to device-link mock")
    static Response postDeviceLinkToMock(Map body) {
        return given()
                .contentType(ContentType.JSON)
                .body(body)
                .urlEncodingEnabled(true)
                .post(ConfigHolder.testConf.deviceLinkMockUrl())
    }

    @NamedVariant
    static Response sendOcspRequest(Flow flow, byte[] body, String chainPath,
                                    @NamedParam Method method = Method.POST,
                                    @NamedParam String contentType = "application/ocsp-request",
                                    @NamedParam String baseUrl = flow.ocspCrlService.ocspUrl) {
        return given()
                .config(RestAssured.config()
                        .encoderConfig(encoderConfig()
                                .appendDefaultContentCharsetToContentTypeIfUndefined(false)))
                .contentType(contentType)
                .accept("application/ocsp-response")
                .body(body)
                .request(method, baseUrl + "/" + chainPath)
    }

    @Step("Post CRL reload trigger")
    static Response postCrlReload(Flow flow, Map body) {
        given()
                .contentType(ContentType.JSON)
                .body(body)
                .post(flow.ocspCrlService.crlreloadUrl)
    }

    @Step("Perform callback")
    static Response performCallback(Map<String, String> params) {
        given()
                .header("Cookie", params.browserCookie)
                .urlEncodingEnabled(false)
                .get(params.callbackUrl)
    }
}
