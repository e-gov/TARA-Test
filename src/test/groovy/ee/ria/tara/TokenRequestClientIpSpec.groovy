package ee.ria.tara

import ee.ria.tara.model.Client
import ee.ria.tara.model.Institution
import ee.ria.tara.model.OidcError
import io.qameta.allure.Feature
import io.restassured.filter.cookie.CookieFilter
import io.restassured.http.Header
import io.restassured.http.Headers
import io.restassured.response.Response
import org.opentest4j.TestAbortedException
import spock.lang.Tag
import spock.util.concurrent.PollingConditions

import java.util.regex.Matcher

import static io.restassured.RestAssured.given
import static org.hamcrest.MatcherAssert.assertThat
import static org.hamcrest.Matchers.is
import static org.hamcrest.Matchers.notNullValue

// These tests assume the test runner reaches TARA from one stable address.
// If they start failing with two different real addresses in the assertion message (neither of them a forged one),
// suspect the runner's network first.
class TokenRequestClientIpSpec extends TaraSpecification {

    // Mock client that allows token requests only from addresses a test runner never has.
    static final Client FORGED_IP_ONLY_CLIENT = ClientStore.mockTokenIpRestricted
    static final List<String> FORGED_IPV4S = FORGED_IP_ONLY_CLIENT.tokenRequestAllowedIpAddresses.findAll { !it.contains(":") }.sort()
    static final String FORGED_IP = FORGED_IPV4S[0]
    static final String OTHER_FORGED_IP = FORGED_IPV4S[1]
    static final String FORGED_IPV6 = FORGED_IP_ONLY_CLIENT.tokenRequestAllowedIpAddresses.find { it.contains(":") }

    def setup() {
        flow.openIdServiceConfiguration = Requests.getOpenidConfiguration(flow.oidcService.fullConfigurationUrl)
    }

    @Feature("TOKEN_REQUEST_ALLOWED_IP")
    def "Token request from an address the client does not allow is refused"() {
        expect: "A token request as a client that allows only other addresses is refused, naming the caller's address and the client"
        refusedIp(requestToken(FORGED_IP_ONLY_CLIENT), FORGED_IP_ONLY_CLIENT.clientId)
    }

    @Feature("TOKEN_REQUEST_ALLOWED_IP")
    def "Token endpoint sees the caller's address as Cloudflare reports it"() {
        given: "The address Cloudflare sees for this test runner"
        Response trace = given().get("${flow.oidcService.fullBaseUrl}/cdn-cgi/trace")
        if (trace.header("CF-RAY") == null) {
            throw new TestAbortedException("Not behind Cloudflare")
        }
        String callerIpFromCloudflare = trace.asString().readLines().find { it.startsWith("ip=") }?.substring(3)

        expect: "The token endpoint names the same address in its refusal"
        assertThat("Token endpoint sees the address Cloudflare sees",
                refusedIp(requestToken(FORGED_IP_ONLY_CLIENT), FORGED_IP_ONLY_CLIENT.clientId), is(callerIpFromCloudflare))
    }

    @Feature("TOKEN_REQUEST_ALLOWED_IP")
    def "Caller cannot change its address at the token endpoint with a forwarding header: #label"() {
        given: "The address the token endpoint sees for this test runner"
        String callerIp = refusedIp(requestToken(FORGED_IP_ONLY_CLIENT), FORGED_IP_ONLY_CLIENT.clientId)

        when: "Request a token with a forged forwarding header, as a client that allows only the forged addresses"
        Response response = requestToken(FORGED_IP_ONLY_CLIENT, headers)
        String seenIp = refusedIp(response, FORGED_IP_ONLY_CLIENT.clientId)

        then: "The request is refused, and the token endpoint still sees the caller's real address"
        // Assumes a stable runner address (see class comment).
        assertThat("Token endpoint sees the caller's real address, not one from the header", seenIp, is(callerIp))

        where:
        label                          | headers
        "single address"               | xForwardedFor(FORGED_IP)
        "several addresses"            | xForwardedFor("${OTHER_FORGED_IP}, ${FORGED_IP}")
        "two header lines"             | xForwardedFor(OTHER_FORGED_IP, FORGED_IP)
        "lowercase header name"        | new Headers(new Header("x-forwarded-for", FORGED_IP))
        "address with port"            | xForwardedFor("${FORGED_IP}:443")
        "IPv6 address"                 | xForwardedFor(FORGED_IPV6)
        "value that is not an address" | xForwardedFor("unknown")
        "Forwarded header"             | new Headers(new Header("Forwarded", "for=${FORGED_IP}"))
    }

    @Tag("admin")
    @Feature("TOKEN_REQUEST_ALLOWED_IP")
    def "Token is issued to a client from its registered address, whatever X-Forwarded-For the caller sends"() {
        given: "The address the token endpoint sees for this test runner"
        String callerIp = refusedIp(requestToken(FORGED_IP_ONLY_CLIENT), FORGED_IP_ONLY_CLIENT.clientId)

        and: "A client that allows only caller address"
        Flow adminFlow = new Flow()
        adminFlow.cookieFilter = new CookieFilter()
        TaraAdminSteps.taraAdminLoginDefaultUser(adminFlow)
        Institution institution = TaraAdminSteps.createInstitutionSetAssignedFields(adminFlow)
        Client client = Client.clientWithDefaultValues(institution)
        // Assumes a stable runner address (see class comment).
        client.tokenRequestAllowedIpAddresses = [callerIp]
        client.secret = "token-request-client-ip-" + UUID.randomUUID()
        TaraAdminSteps.createClient(adminFlow, client)
        TaraAdminSteps.setClientSecret(adminFlow, client.clientId, client.secret)

        and: "The incoming proxy has loaded the new client's allowed addresses"
        new PollingConditions(timeout: 120, delay: 2).eventually {
            // every InProxy node has reloaded
            assert (1..6).every {
                Response response = requestToken(client)
                response.statusCode == 400 && response.jsonPath().getString("error") == OidcError.INVALID_GRANT.code
            }
        }

        when: "Log in and request a token, with and without forged X-Forwarded-For"
        Response withoutHeader = loginAndRequestToken(client, new Headers())
        Response withForgedAddress = loginAndRequestToken(client, xForwardedFor(FORGED_IP))
        Response withTwoHeaderLines = loginAndRequestToken(client, xForwardedFor(OTHER_FORGED_IP, FORGED_IP))

        then: "A token is issued every time"
        assertTokenIssued("without the header", withoutHeader)
        assertTokenIssued("with a forged address", withForgedAddress)
        assertTokenIssued("with two header lines", withTwoHeaderLines)

        cleanup:
        if (institution) {
            TaraAdminSteps.deleteInstitutionWithClients(adminFlow, institution)
        }
    }

    // A complete Web eID login as the client, then the token request with the given extra headers.
    private Response loginAndRequestToken(Client client, Headers headers) {
        Flow loginFlow = new Flow()
        loginFlow.cookieFilter = new CookieFilter()
        loginFlow.openIdServiceConfiguration = flow.openIdServiceConfiguration
        Steps.startAuthenticationInTaraWithClient(loginFlow, client)
        String authorizationCode = Steps.getAuthorizationCodeWithWebEid(loginFlow)
        return Requests.webTokenBasicRequest(loginFlow, authorizationCode, loginFlow.client, headers)
    }

    private static Headers xForwardedFor(String... values) {
        return new Headers(values.collect { new Header("X-Forwarded-For", it) })
    }

    private static void assertTokenIssued(String label, Response response) {
        assertThat("Correct HTTP status ${label}", response.statusCode, is(200))
        assertThat("ID token exists ${label}", response.jsonPath().getString("id_token"), is(notNullValue()))
    }

    // A token request with the client's own secret and an authorization code that is never valid.
    private Response requestToken(Client client, Headers headers = new Headers()) {
        return Requests.webTokenBasicRequest(flow, "not-a-real-code", client, headers)
    }

    private static String refusedIp(Response response, String clientId) {
        assertThat("Correct HTTP status", response.statusCode, is(400))
        assertThat("Correct Content-Type", response.contentType, is("application/json"))
        assertThat("Correct error", response.jsonPath().getString("error"), is(OidcError.UNAUTHORIZED_CLIENT.code))
        String description = response.jsonPath().getString("error_description")
        Matcher matcher = description =~ /^IP address ([0-9a-fA-F.:]+) is not whitelisted for client_id "${clientId}"$/
        assertThat("Error names an IP address and the client: " + description, matcher.matches(), is(true))
        return matcher.group(1)
    }
}
