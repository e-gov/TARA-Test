package ee.ria.tara

import ee.ria.tara.model.ErrorMessage
import ee.ria.tara.util.ErrorValidator
import io.qameta.allure.Feature
import io.restassured.filter.cookie.CookieFilter
import io.restassured.response.Response
import org.apache.commons.lang3.RandomStringUtils
import org.apache.http.HttpStatus

import static io.restassured.RestAssured.given
import static org.hamcrest.MatcherAssert.assertThat
import static org.hamcrest.Matchers.containsString
import static org.hamcrest.Matchers.allOf
import static org.hamcrest.Matchers.is

class AuthInitSpec extends TaraSpecification {

    def setup() {
        flow.cookieFilter = new CookieFilter()
    }

    @Feature("AUTH_INIT_ENDPOINT")
    def "Request initialize authentication"() {
        given:
        Response initOIDCServiceSession = Steps.startAuthenticationInOidc(flow)

        when:
        Response response = Steps.createLoginSession(flow, initOIDCServiceSession)

        then:
        assertThat("Correct HTTP status code", response.statusCode, is(200))
        assertThat("Correct Content-Type", response.contentType, is("text/html;charset=UTF-8"))
        assertThat("Correct cookie attributes", response.detailedCookie("__Host-SESSION").toString(), allOf(containsString("Secure"), containsString("HttpOnly"), containsString("Path=/"), containsString("SameSite=Lax")))
    }

    @Feature("AUTH_INIT_ENDPOINT")
    def "Request initialize authentication language: #requestLocale"() {
        given:
        Map paramsMap = OpenIdUtils.getAuthorizationParameters(flow, "openid", requestLocale)
        Response initOIDCServiceSession = Steps.startAuthenticationInOidcWithParams(flow, paramsMap)

        when:
        Response response = Steps.createLoginSession(flow, initOIDCServiceSession)

        then:
        assertThat("Correct HTTP status code", response.statusCode, is(200))
        assertThat("Correct language", response.header("Content-Language"), is(responseLocale))
        assertThat("Correct title", response.htmlPath().getString("html.head.title"), is(title))

        where:
        requestLocale || responseLocale | title
        "et"          || "et"           | "Riigi autentimisteenus - Turvaline autentimine asutuste e-teenustes"
        "en"          || "en"           | "State authentication service - Secure authentication for e-services"
        "ru"          || "ru"           | "Государственная услуга аутентификации - Для безопасной аутентификации в э-услугах"
        "fi"          || "et"           | "Riigi autentimisteenus - Turvaline autentimine asutuste e-teenustes"
        ""            || "et"           | "Riigi autentimisteenus - Turvaline autentimine asutuste e-teenustes"
    }

    @Feature("AUTH_INIT_ENDPOINT")
    def "Request initialize authentication with more than 10 languages in Accept-Language header"() {
        given:
        Response initOIDCServiceSession = Steps.startAuthenticationInOidc(flow)

        when:
        Response response = given()
                .filter(flow.cookieFilter)
                .header("Accept-Language", "et-EE,et;q=0.9,en-GB;q=0.8,en;q=0.7,fr-FR;q=0.6,fr;q=0.5,ru-RU;q=0.4,ru;q=0.3,el-GR;q=0.2,el;q=0.1,en-US;q=0.1")
                .redirects().follow(false)
                .get(initOIDCServiceSession.header("location"))

        then:
        assertThat("Correct HTTP status code", response.statusCode, is(200))
    }

    @Feature("AUTH_INIT_ENDPOINT")
    def "Initialize authentication session with: #label"() {
        given:
        Steps.startAuthenticationInOidc(flow)

        when: "Login init request with invalid parameters"
        Response initResponse = Requests.getRequestWithParams(flow, flow.loginService.fullInitUrl, paramsMap)

        then:
        ErrorValidator.validate(initResponse, HttpStatus.SC_BAD_REQUEST, errorMessage)

        where:
        paramsMap                                                   | label                                    || errorMessage
        [lang: "zu", login_challenge: "12345"]                      | "invalid language code"                  || "authInit.language: supported values are: 'et', 'en', 'ru'"
        [login_challenge: "12345"]                                  | "not existing login_challenge value"     || ErrorMessage.INVALID_LOGIN_CHALLENGE.message
        [:]                                                         | "login_challenge param is missing"       || "Required request parameter 'login_challenge' for method parameter type String is not present"
        [login_challenge: null]                                     | "empty login_challenge value"            || "authInit.loginChallenge: only characters and numbers allowed"
        [login_challenge: "+372&+(aa"]                              | "invalid symbols &+( in login_challenge" || "authInit.loginChallenge: only characters and numbers allowed"
        [login_challenge: RandomStringUtils.random(51, true, true)] | "too long login_challenge"               || "authInit.loginChallenge: size must be between 0 and 50"
        [lang: ["et", "zu"], login_challenge: "12345"]              | "multiple language codes"                || ErrorMessage.DUPLICATE_PARAMETERS.message
        [lang: "et", login_challenge: ["12345", "54321"]]           | "multiple login challenges"              || ErrorMessage.DUPLICATE_PARAMETERS.message
    }
}
