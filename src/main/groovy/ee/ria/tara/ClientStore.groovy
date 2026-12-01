package ee.ria.tara

import com.fasterxml.jackson.databind.ObjectMapper
import ee.ria.tara.configuration.ConfigHolder
import ee.ria.tara.model.Client
import ee.ria.tara.model.Institution

class ClientStore {

    static final String MOCK_SETUP_RESOURCE = "/admin-setup"

    @Lazy
    static Client specificProxyService = new Client(
            clientId: ConfigHolder.testConf.specificProxyServiceClientId(),
            redirectUris: [ConfigHolder.testConf.specificProxyServiceRedirectUri()] as Set,
            secret: ConfigHolder.testConf.specificProxyServiceSecret())

    @Lazy
    static Client mockPublic = readMockClientJson("client-mock-public")

    @Lazy
    static Client mockPrivate = readMockClientJson("client-mock-private")

    @Lazy
    static Client mockLegal = readMockClientJson("client-mock-legal")

    @Lazy
    static Client mockRelyingParty = readMockClientJson("client-mock-relying-party")

    @Lazy
    static Client mockSecretPost = readMockClientJson("client-mock-secret-post")

    @Lazy
    static Client mockAcrLow = readMockClientJson("client-mock-acr-low")

    @Lazy
    static Client mockAcrSubstantial = readMockClientJson("client-mock-acr-substantial")

    @Lazy
    static Client mockAcrHigh = readMockClientJson("client-mock-acr-high")

    @Lazy
    static Client mockTokenIpRestricted = readMockClientJson("client-mock-token-ip-restricted")

    static List<Client> mockClients() {
        [mockPublic, mockPrivate, mockLegal, mockRelyingParty, mockSecretPost, mockAcrLow, mockAcrSubstantial, mockAcrHigh,
         mockTokenIpRestricted]
    }

    static List<Institution> mockInstitutions() {
        ["institution-mock-public", "institution-mock-private"].collect { readMockSetupJson(it, Institution) }
    }

    // Mock clients have no secret in their file; all of them share the configured one
    static Client readMockClientJson(String fileName) {
        Client client = readMockSetupJson(fileName, Client)
        client.secret = ConfigHolder.testConf.clientDefaultSecret()
        return client
    }

    static <T> T readMockSetupJson(String fileName, Class<T> type) {
        String resource = "${MOCK_SETUP_RESOURCE}/${fileName}.json"
        InputStream stream = ClientStore.getResourceAsStream(resource)
        if (stream == null) {
            throw new IllegalStateException("Mock setup file not found on classpath: ${resource}")
        }
        return stream.withCloseable { new ObjectMapper().readValue(it, type) }
    }
}
