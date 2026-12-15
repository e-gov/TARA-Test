package ee.ria.tara.clientimport

import ee.ria.tara.ClientStore
import ee.ria.tara.Flow
import ee.ria.tara.TaraAdminSteps
import ee.ria.tara.configuration.ConfigHolder
import ee.ria.tara.model.Client
import ee.ria.tara.model.Institution
import io.restassured.filter.cookie.CookieFilter
import org.slf4j.Logger
import org.slf4j.LoggerFactory

class ClientImporter {

    private static final Logger log = LoggerFactory.getLogger(ClientImporter)

    static void importClients(ClientImportMode mode) {
        if (mode == ClientImportMode.OFF) {
            log.info("Mock client import is off")
            return
        }

        Map<String, Institution> institutions = ClientStore.mockInstitutions().collectEntries { [it.registryCode, it] }
        List<Client> clients = ClientStore.mockClients()
        clients.each { client ->
            client.institution = institutions[client.institutionMetainfo.registryCode]
            if (client.institution == null) {
                throw new IllegalStateException("No mock institution file for registry code " +
                        "${client.institutionMetainfo.registryCode} of client ${client.clientId}")
            }
        }

        Flow flow = new Flow()
        flow.cookieFilter = new CookieFilter()
        TaraAdminSteps.taraAdminLoginDefaultUser(flow)

        Map<String, Institution> existingInstitutions = TaraAdminSteps.getAllInstitutions(flow)
                .collectEntries { [it.registryCode, it] }
        institutions.values().each { institution ->
            try {
                Institution existing = existingInstitutions[institution.registryCode]
                if (existing == null) {
                    TaraAdminSteps.createInstitution(flow, institution)
                    log.info("Mock institution ${institution.registryCode} created")
                } else if (mode == ClientImportMode.ADD_AND_UPDATE) {
                    institution.id = existing.id
                    TaraAdminSteps.updateInstitution(flow, institution)
                    log.info("Mock institution ${institution.registryCode} updated")
                } else {
                    log.info("Mock institution ${institution.registryCode} exists, skipped")
                }
            } catch (Exception | AssertionError e) {
                throw new IllegalStateException(
                        "Importing mock institution ${institution.registryCode} failed: ${e.message ?: e.class.simpleName}", e)
            }
        }

        boolean clientsChanged = false
        Map<String, Client> existingClients = TaraAdminSteps.getAllClients(flow).collectEntries { [it.clientId, it] }
        clients.each { client ->
            try {
                Client existing = existingClients[client.clientId]
                if (existing == null) {
                    TaraAdminSteps.createClient(flow, client)
                    TaraAdminSteps.setClientSecret(flow, client.clientId)
                    clientsChanged = true
                    log.info("Mock client ${client.clientId} created")
                } else if (mode == ClientImportMode.ADD_AND_UPDATE) {
                    client.id = existing.id
                    TaraAdminSteps.updateClient(flow, client)
                    TaraAdminSteps.setClientSecret(flow, client.clientId)
                    clientsChanged = true
                    log.info("Mock client ${client.clientId} updated")
                } else {
                    log.info("Mock client ${client.clientId} exists, skipped")
                }
            } catch (Exception | AssertionError e) {
                throw new IllegalStateException(
                        "Importing mock client ${client.clientId} failed: ${e.message ?: e.class.simpleName}", e)
            }
        }

        if (clientsChanged) {
            waitForInProxyRefresh()
        }
    }

    private static void waitForInProxyRefresh() {
        int seconds = ConfigHolder.testConf.clientImportWaitSeconds()
        if (seconds > 0) {
            log.info("Waiting ${seconds} s for InProxy refresh")
            Thread.sleep(seconds * 1000L)
        }
    }
}
