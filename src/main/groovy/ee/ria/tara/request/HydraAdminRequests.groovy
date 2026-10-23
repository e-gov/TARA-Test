package ee.ria.tara.request

import ee.ria.tara.Flow
import io.qameta.allure.Step
import io.restassured.http.ContentType
import io.restassured.response.Response

import static io.restassured.RestAssured.given

class HydraAdminRequests {

    @Step("Patch client secret in OIDC service")
    static Response patchClientSecret(Flow flow, String clientId, String secretValue) {
        List<Map> patch = [[op: "replace", path: "/client_secret", value: secretValue]]
        return given()
                .contentType(ContentType.JSON)
                .body(patch)
                .urlEncodingEnabled(true)
                .patch("${flow.oidcService.fullAdminUrl}/admin/clients/${clientId}")
    }
}
