package ee.ria.tara.configuration

import ee.ria.tara.clientimport.ClientImportMode
import ee.ria.tara.clientimport.ClientImportModeConverter
import org.aeonbits.owner.Config
import org.aeonbits.owner.Config.ConverterClass
import org.aeonbits.owner.Config.DefaultValue
import org.aeonbits.owner.Config.Key

interface TestConf extends Config {
    @Key("restAssured.consoleLogging")
    Boolean restAssuredConsoleLogging()

    String env()

    Boolean isLocal()

    @Key("specificProxyService.clientId")
    String specificProxyServiceClientId()

    @Key("specificProxyService.redirectUri")
    String specificProxyServiceRedirectUri()

    @Key("specificProxyService.secret")
    String specificProxyServiceSecret()

    @Key("clientImport")
    @DefaultValue("add_missing")
    @ConverterClass(ClientImportModeConverter)
    ClientImportMode clientImport()

    @Key("clientImportWaitSeconds")
    @DefaultValue("12")
    Integer clientImportWaitSeconds()

    @Key("clientDefaultSecret")
    String clientDefaultSecret()

    String sidDeviceLinkBase()

    String deviceLinkMockUrl()

    String ocspResponderCertPath()
}
