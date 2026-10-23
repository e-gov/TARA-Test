package ee.ria.tara

import com.nimbusds.jose.jwk.JWKSet
import ee.ria.tara.configuration.*
import io.restassured.filter.cookie.CookieFilter
import io.restassured.path.json.JsonPath

abstract class BaseService {
    String protocol
    String host
    String port

    String nodeProtocol
    String nodeHost
    String nodePort

    @Lazy baseUrl = "${protocol}://${host}"
    @Lazy fullBaseUrl = "${baseUrl}${Utils.portCheck(port)}"
    @Lazy fullNodeUrl = "${nodeProtocol}://${nodeHost}${Utils.portCheck(nodePort)}"

    BaseService(conf) {
        this.protocol = conf.protocol()
        this.host = conf.host()
        this.port = conf.port()

        switch (conf) {
            case InproxyServiceConf: // fall through
            case CaProxyServiceConf: // fall through
            case AdminServiceConf: // fall through
            case ForeignIdpConf: // fall through
            case DemoClientConf:
                this.nodeProtocol = this.protocol
                this.nodeHost = this.host
                this.nodePort = this.port
                break
            default:
                this.nodeProtocol = conf.nodeProtocol()
                this.nodeHost = conf.nodeHost()
                this.nodePort = conf.nodePort()
        }
    }
}

class LoginService extends BaseService {
    String initUrl
    String midInitUrl
    String midPollUrl
    String midCancelUrl
    String webEidInitUrl
    String webEidLoginUrl
    String authAcceptUrl
    String authRejectUrl
    String consentUrl
    String consentConfirmUrl
    String authLegalInitUrl
    String authLegalPersonUrl
    String authLegalConfirmUrl
    String errorUrl
    String eidasInitUrl
    String eidasCallbackUrl
    String idCardEndpointUsername
    String idCardEndpointPassword

    @Lazy fullWebEidInitUrl = "${baseUrl}${webEidInitUrl}"
    @Lazy fullWebEidLoginUrl = "${baseUrl}${webEidLoginUrl}"

    @Lazy fullInitUrl = "${fullBaseUrl}${initUrl}"
    @Lazy fullMidInitUrl = "${fullBaseUrl}${midInitUrl}"
    @Lazy fullMidPollUrl = "${fullBaseUrl}${midPollUrl}"
    @Lazy fullMidCancelUrl = "${fullBaseUrl}${midCancelUrl}"

    // SID
    @Lazy sidBaseUrl = "${fullBaseUrl}/auth/sid"
    @Lazy sidQrCodeInitUrl = "${sidBaseUrl}/qr-code/init"
    @Lazy sidQrCodePollUrl = "${sidBaseUrl}/qr-code/poll"
    @Lazy sidQrCodeCancelUrl = "${sidBaseUrl}/qr-code/cancel"
    @Lazy sidWeb2AppInitUrl = "${sidBaseUrl}/web2app/init"
    @Lazy sidWeb2AppPollUrl = "${sidBaseUrl}/web2app/poll"
    @Lazy sidWeb2AppPollCancelUrl = "${sidBaseUrl}/web2app/poll/cancel"
    @Lazy sidWeb2AppCallbackUrl = "${sidBaseUrl}/web2app/callback"
    @Lazy sidWeb2AppCallbackPollUrl = "${sidBaseUrl}/web2app/callback/poll"
    @Lazy sidWeb2AppCallbackPollCancelUrl = "${sidBaseUrl}/web2app/callback/poll/cancel"

    @Lazy fullAuthAcceptUrl = "${fullBaseUrl}${authAcceptUrl}"
    @Lazy fullAuthRejectUrl = "${fullBaseUrl}${authRejectUrl}"
    @Lazy fullConsentUrl = "${fullBaseUrl}${consentUrl}"
    @Lazy fullConsentConfirmUrl = "${fullBaseUrl}${consentConfirmUrl}"
    @Lazy fullErrorUrl = "${fullBaseUrl}${errorUrl}"
    @Lazy fullEidasInitUrl = "${fullBaseUrl}${eidasInitUrl}"
    @Lazy fullAuthLegalInitUrl = "${fullBaseUrl}${authLegalInitUrl}"
    @Lazy fullAuthLegalPersonUrl = "${fullBaseUrl}${authLegalPersonUrl}"
    @Lazy fullAuthLegalConfirmUrl = "${fullBaseUrl}${authLegalConfirmUrl}"

    LoginService(LoginServiceConf conf) {
        super(conf)
        this.initUrl = conf.initUrl()
        this.midInitUrl = conf.midInitUrl()
        this.midPollUrl = conf.midPollUrl()
        this.midCancelUrl = conf.midCancelUrl()
        this.webEidInitUrl = conf.webEidInitUrl()
        this.webEidLoginUrl = conf.webEidLoginUrl()
        this.authAcceptUrl = conf.authAcceptUrl()
        this.authRejectUrl = conf.authRejectUrl()
        this.consentUrl = conf.consentUrl()
        this.consentConfirmUrl = conf.consentConfirmUrl()
        this.errorUrl = conf.errorUrl()
        this.eidasInitUrl = conf.eidasInitUrl()
        this.eidasCallbackUrl = conf.eidasCallbackUrl()
        this.authLegalInitUrl = conf.authLegalInitUrl()
        this.authLegalPersonUrl = conf.authLegalPersonUrl()
        this.authLegalConfirmUrl = conf.authLegalConfirmUrl()
        this.idCardEndpointUsername = conf.idUsername()
        this.idCardEndpointPassword = conf.idPassword()
    }

    @Override
    String toString() {
        return "Login service"
    }
}

class OidcService extends BaseService {
    String authorizationUrl
    String jwksUrl
    String configurationUrl
    String adminProtocol
    String adminHost
    String adminPort
    Map cookies = [:]

    @Lazy fullAuthorizationUrl = "${baseUrl}${authorizationUrl}"
    @Lazy fullJwksUrl = "${baseUrl}${jwksUrl}"
    @Lazy fullConfigurationUrl = "${baseUrl}${configurationUrl}"
    @Lazy fullAdminUrl = "${adminProtocol}://${adminHost}${Utils.portCheck(adminPort)}"

    OidcService(OidcServiceConf conf) {
        super(conf)
        this.authorizationUrl = conf.authorizationUrl()
        this.jwksUrl = conf.jwksUrl()
        this.configurationUrl = conf.configurationUrl()
        this.adminProtocol = conf.adminProtocol()
        this.adminHost = conf.adminHost()
        this.adminPort = conf.adminPort()
    }

    @Override
    String toString() {
        return "OIDC service"
    }
}

class ForeignIdpProvider extends BaseService {
    String responseUrl

    @Lazy fullResponseUrl = "${fullBaseUrl}${responseUrl}"

    ForeignIdpProvider(ForeignIdpConf conf) {
        super(conf)
        this.responseUrl = conf.responseUrl()
    }
}

class ForeignProxyService extends BaseService {
    String consentUrl

    @Lazy fullConsentUrl = "${fullBaseUrl}${consentUrl}"

    ForeignProxyService(CaProxyServiceConf conf) {
        super(conf)
        this.consentUrl = conf.consentUrl()
    }
}

class TaraAdminService extends BaseService {
    String username
    String password
    String xsrfToken
    String jsessionId

    TaraAdminService(AdminServiceConf conf) {
        super(conf)
        this.username = conf.username()
        this.password = conf.password()
    }

    @Override
    String toString() {
        return "Tara admin"
    }
}

class InproxyService extends BaseService {

    InproxyService(InproxyServiceConf conf) {
        super(conf)
    }

    @Override
    String toString() {
        return "Inproxy service"
    }
}

class OcspCrlService extends BaseService {
    String responderSubjectCN

    @Lazy ocspUrl = "${fullBaseUrl}/ocsp"
    @Lazy ocspNodeUrl = "${fullNodeUrl}/ocsp"
    @Lazy crlreloadUrl = "${fullNodeUrl}/actuator/crlreload"

    OcspCrlService(OcspCrlServiceConf conf) {
        super(conf)
        this.responderSubjectCN = conf.responderSubjectCN()
    }

    @Override
    String toString() {
        return "OcspCrl service"
    }
}

class DemoClient extends BaseService {

    DemoClient(DemoClientConf conf) {
        super(conf)
    }

    @Override
    String toString() {
        return "Demo client"
    }
}

class Flow {
    OidcService oidcService
    LoginService loginService
    ForeignIdpProvider foreignIdpProvider
    ForeignProxyService foreignProxyService
    TaraAdminService taraAdminService
    InproxyService inproxyService
    OcspCrlService ocspCrlService

    CookieFilter cookieFilter
    String clientId
    String clientSecret
    String redirectUri
    String sessionId
    String code
    String locale
    String csrf
    String loginChallenge
    String authCertificate

    String state
    String nonce
    JWKSet jwkSet
    JsonPath openIdServiceConfiguration

    String nextEndpoint
    String requestMessage
    String responseMessage
    String relayState

    Flow() {
        this.loginService = new LoginService(ConfigHolder.loginService)
        this.oidcService = new OidcService(ConfigHolder.oidcService)
        this.foreignIdpProvider = new ForeignIdpProvider(ConfigHolder.foreignIdp)
        this.foreignProxyService = new ForeignProxyService(ConfigHolder.caProxyService)
        this.taraAdminService = new TaraAdminService(ConfigHolder.adminService)
        this.inproxyService = new InproxyService(ConfigHolder.inproxyService)
        this.ocspCrlService = new OcspCrlService(ConfigHolder.ocspCrlService)
    }
}
