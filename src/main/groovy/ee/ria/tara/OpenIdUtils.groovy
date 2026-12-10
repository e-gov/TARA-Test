package ee.ria.tara

import com.nimbusds.jose.JOSEException
import com.nimbusds.jose.JWSVerifier
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.*
import com.nimbusds.jwt.SignedJWT
import ee.ria.tara.model.Client
import ee.ria.tara.model.LoA
import org.apache.commons.codec.digest.DigestUtils
import org.apache.commons.lang3.RandomStringUtils

class OpenIdUtils {
    static Boolean isTokenSignatureValid(JWKSet jwkSet, SignedJWT signedJWT) throws JOSEException {
        List<JWK> matches = new JWKSelector(new JWKMatcher.Builder()
                .keyType(KeyType.RSA)
                .build())
                .select(jwkSet)

        RSAKey rsaKey = (RSAKey) matches.get(0)
        JWSVerifier verifier = new RSASSAVerifier(rsaKey)
        return signedJWT.verify(verifier)
    }

    static Map getAuthorizationParameters(Flow flow, String scope = "openid", String uiLocales = "et") {
        authorizationParameters(flow, ClientStore.mockPublic, scope, uiLocales)
    }

    static Map getAuthorizationParametersWithClient(Flow flow, Client client) {
        authorizationParameters(flow, client)
    }

    static Map getAuthorizationParametersForLegalPersonClient(Flow flow, String scope = "openid legalperson", String uiLocales = "et") {
        authorizationParameters(flow, ClientStore.mockLegal, scope, uiLocales)
    }

    static Map getAuthorizationParametersForSpecificProxyService(Flow flow, String scope = "openid", String uiLocales = "et") {
        authorizationParameters(flow, ClientStore.specificProxyService, scope, uiLocales)
    }

    static Map getAuthorizationParametersWithAcrValues(Flow flow, LoA acrValues) {
        getAuthorizationParametersWithAcrValues(flow, acrValues.toString())
    }

    static Map getAuthorizationParametersWithAcrValues(Flow flow, String acrValues = LoA.SUBSTANTIAL) {
        authorizationParameters(flow, ClientStore.mockPublic) + [acr_values: acrValues]
    }

    private static Map authorizationParameters(Flow flow, Client client, String scope = "openid", String uiLocales = "et") {
        flow.setState(Base64.getEncoder().encodeToString(DigestUtils.sha256(RandomStringUtils.random(16))))
        flow.setNonce(Base64.getEncoder().encodeToString(DigestUtils.sha256(RandomStringUtils.random(16))))
        flow.setClient(client.clone())
        return [ui_locales   : uiLocales,
                response_type: "code",
                scope        : scope,
                client_id    : client.clientId,
                redirect_uri : client.redirectUri,
                state        : flow.state,
                nonce        : flow.nonce]
    }
}
