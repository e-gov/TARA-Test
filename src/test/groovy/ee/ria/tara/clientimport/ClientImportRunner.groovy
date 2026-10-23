package ee.ria.tara.clientimport

import ee.ria.tara.configuration.ConfigHolder
import io.restassured.RestAssured

// Imports mock institutions and clients on demand
class ClientImportRunner {

    static void main(String[] args) {
        RestAssured.useRelaxedHTTPSValidation()
        ClientImportMode mode = ConfigHolder.testConf.clientImport()
        ClientImporter.importClients(mode == ClientImportMode.OFF ? ClientImportMode.ADD_MISSING : mode)
    }
}
