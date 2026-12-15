<img src="doc/img/eu_regional_development_fund_horizontal.jpg" width="350" height="200">

# TARA integration tests

Tests for TARA (both Hydra OIDC and Estonian specific login service component)

## Prerequisites

* Java 21 JDK
* SUT (TARA) - either deployed or running locally (in docker).
* Network access to sid.demo.sk.ee:443
* Fetch the tests:
  `git clone https://github.com/e-gov/TARA-Test`

## Configuring the test

Configure the properties file.
application.properties file needs to be either in `src/test/resources` directory
or its location configured with .env file `src/test/resources`.
Example of .env file:

```
configuration_base_path=/home/me/IdeaProjects/tara-configuration
configuration_path=dev-local
```   

The example application.properties file with values is given `../src/test/resource/sample_application.properties`

Description of values:

**oidcservice** - Hydra OIDC service parameters

**loginservice** - Estonian specific login service parameters

**ca-proxyservice** - Foreign country (CA) proxy service configuration for eIDAS authentication tests.

**idp** - Foreign country (CA) identity provider configuration for eIDAS authentication tests.

**adminservice** - Tara admin service configurations.

**test** - Tara test configurations.

| Parameter                            | Default                                           | Description                                                              |
|--------------------------------------|---------------------------------------------------|--------------------------------------------------------------------------|
| oidcservice.protocol                 | https                                             | Service protocol.                                                        |
| oidcservice.host                     | oidc-service                                      | Service URL.                                                             |
| oidcservice.port                     | 8443                                              | Service port.                                                            |
| oidcservice.node.protocol            | https                                             | OIDC service node protocol.                                              |
| oidcservice.node.host                | oidc-service-backend                              | OIDC service node URL.                                                   |
| oidcservice.node.port                | 8444                                              | OIDC service node port.                                                  |
| oidcservice.admin.protocol           | https                                             | OIDC service admin API protocol.                                         |
| oidcservice.admin.host               | oidc-service-backend                              | OIDC service admin API host.                                             |
| oidcservice.admin.port               | 4445                                              | OIDC service admin API port.                                             |
| oidcservice.authenticationRequestUrl | /oauth2/auth                                      | OIDC flow start endpoint.                                                |
| oidcservice.configurationUrl         | /.well-known/openid-configuration                 | OIDC metadata endpoint.                                                  |
| oidcservice.jwksUrl                  | /.well-known/jwks.json                            | Signing key info endpoint.                                               |
| loginservice.protocol                | https                                             | Service protocol.                                                        |
| loginservice.host                    | login-service-backend                             | Service URL.                                                             |
| loginservice.port                    | 8444                                              | Service port.                                                            |
| loginservice.node.protocol           | https                                             | Login service node protocol.                                             |
| loginservice.node.host               | login-service-backend                             | Login service node URL.                                                  |
| loginservice.node.port               | 8444                                              | Login service node port.                                                 |
| loginservice.initUrl                 | /auth/init                                        | Authentication start endpoint in login service.                          |
| loginservice.midInitUrl              | /auth/mid/init                                    | Mobile-ID start endpoint.                                                |
| loginservice.midPollUrl              | /auth/mid/poll                                    | Mobile-ID status polling endpoint.                                       |
| loginservice.midCancelUrl            | /auth/mid/poll/cancel                             | Mobile-ID cancel endpoint.                                               |
| loginservice.webEidInitUrl           | /auth/id/init                                     | ID-card start endpoint.                                                  |
| loginservice.webEidLoginUrl          | /auth/id/login                                    | ID-card authentication endpoint for submitting Web eID token.            |
| loginservice.authAcceptUrl           | /auth/accept                                      | Authentication accept endpoint.                                          |
| loginservice.authRejectUrl           | /auth/reject                                      | Authentication reject endpoint.                                          |
| loginservice.errorUrl                | /oidc-error                                       | Error status endpoint.                                                   |
| loginservice.eidasInitUrl            | /auth/eidas/init                                  | eIDAS authentication start endpoint.                                     |
| loginservice.eidasCallbackUrl        | /auth/eidas/callback                              | eIDAS authentication return endpoint.                                    |
| loginservice.authLegalInitUrl        | /auth/legalperson/init                            | Legal person authentication start endpoint.                              |
| loginservice.authLegalPersonUrl      | /auth/legalperson                                 | Legal person selection endpoint.                                         |
| loginservice.authLegalConfirmUrl     | /auth/legalperson/confirm                         | Legal person confirmation endpoint.                                      |
| loginservice.consentUrl              | /auth/consent                                     | Authentication consent selection endpoint.                               |
| loginservice.consentConfirmUrl       | /auth/consent/confirm                             | Authentication consent confirmation endpoint                             |
| loginservice.id.username             | f5                                                | Basic authentication username, used in ID-Card tests                     |
| loginservice.id.password             | changeme                                          | Basic authentication password, used in ID-Card tests                     |
| ca-proxyservice.protocol             | https                                             | Service protocol.                                                        |
| ca-proxyservice.host                 | eidas-caproxy                                     | Service URL.                                                             |
| ca-proxyservice.port                 | 8080                                              | Service port.                                                            |
| ca-proxyservice.consentUrl           | /SpecificProxyService/AfterCitizenConsentResponse | Authentication consent endpoint.                                         |
| idp.protocol                         | https                                             | Service protocol.                                                        |
| idp.host                             | eidas-caproxy                                     | Service URL.                                                             |
| idp.port                             | 8081                                              | Service port.                                                            |
| idp.responseUrl                      | /IdP/Response                                     | Authentication response endpoint.                                        |
| adminservice.protocol                | https                                             | Service protocol.                                                        |
| adminservice.host                    | admin-service                                     | Service URL.                                                             |
| adminservice.port                    | 8445                                              | Service port.                                                            |
| adminservice.username                |                                                   | Admin service username.                                                  |
| adminservice.password                |                                                   | Admin service password.                                                  |
| inproxyservice.protocol              | https                                             | Inproxy service protocol.                                                |
| inproxyservice.host                  | inproxy-service                                   | Inproxy service URL.                                                     |
| inproxyservice.port                  | 8444                                              | Inproxy service port.                                                    |
| ocspcrlservice.protocol              | https                                             | OCSP-CRL-Fallback service protocol.                                      |
| ocspcrlservice.host                  | ocspcrl                                           | OCSP-CRL-Fallback service URL.                                           |
| ocspcrlservice.port                  | 14443                                             | OCSP-CRL-Fallback service port.                                          |
| ocspcrlservice.node.protocol         | https                                             | OCSP-CRL-Fallback service node protocol.                                 |
| ocspcrlservice.node.host             | ocspcrl                                           | OCSP-CRL-Fallback service node URL.                                      |
| ocspcrlservice.node.port             | 14443                                             | OCSP-CRL-Fallback service node port.                                     |
| ocspcrlservice.responderSubjectCN    | local-ocsp                                        | OCSP-CRL-Fallback responder subject CN.                                  |
| democlient.protocol                  | https                                             | Demo client service protocol.                                            |
| democlient.host                      | client                                            | Demo client service URL.                                                 |
| democlient.port                      | 31443                                             | Demo client service port.                                                |
| eidtestpki.managementApiUrl          | http://eid-test-pki:8082                          | ee-eid-test-pki management API URL                                       |
| test.env                             | dev-local                                         | Allows enabling env specific behavior (like debug logging in local env). |
| test.isLocal                         | true                                              | Allows enabling local-only adjustments.                                  |
| test.restAssured.consoleLogging      | true                                              | Enables console logging for rest-assured.                                |
| test.sidDeviceLinkBase               | https://sid.demo.sk.ee/device-link                | Smart-ID device-link base URL (iOS Universal Link/Android App Link).     |
| test.deviceLinkMockUrl               | https://sid.demo.sk.ee/mock/device-link           | Smart-ID device-link mock URL.                                           |
| test.specificProxyService.clientId   |                                                   | Specific proxy service OIDC client id.                                   |
| test.specificProxyService.redirectUri|                                                   | Specific proxy service OIDC client redirect URI.                         |
| test.specificProxyService.secret     |                                                   | Specific proxy service OIDC client secret.                               |
| test.clientImport                    | add_missing                                       | Add mock clients before tests: `off`, `add_missing` or `add_and_update`. |
| test.clientImportWaitSeconds         | 12                                                | Wait for InProxy refresh after mock client changes.                      |
| test.clientDefaultSecret             |                                                   | Secret shared by all mock clients.                                       |
| test.ocspResponderCertPath           | src/test/resources/certs/ocsp.cer.pem             | Path to OCSP responder certificate.                                      |

## Executing tests

* Start tests from IDE
* Start tests from command line:
    * All tests: `mvn clean test`
    * Single specification (test class): `mvn clean test -Dtest=<testClass>`
    * Single test: `mvn clean test -Dtest=<testClass>#<testMethod>`
    * Excluding tags: `mvn clean test -DexcludedGroups=<tag>[,<tag>...]`
    * Running only tagged tests: `mvn clean test -Dgroups=<tag>[,<tag>...]`
* Start tests in docker

```bash 
# With console logging
docker compose up
```

```bash
# In the background
docker compose up -d
```

## Test clients

The mock institutions and clients (`institution-mock-*.json`, `client-mock-*.json` in
`src/test/resources/admin-setup`) belong to this repository. Before the tests, the missing ones are created
through the admin service and their secret is set to `test.clientDefaultSecret`. Existing ones are left as they are,
unless
`test.clientImport=add_and_update`, which also updates them to match the files. The value is case-insensitive;
an unknown value fails all tests before any of them runs.
The specific proxy service client is provisioned by the environment; the tests take its id, redirect URI and
secret from `test.specificProxyService.*`.

For partial local runs, set `test.clientImport=off` and import on demand (as `add_missing` when the setting is `off`) by
running
`ClientImportRunner` (`src/test/groovy/ee/ria/tara/clientimport/ClientImportRunner.groovy`) from the IDE, or:

```bash
mvn test-compile org.codehaus.mojo:exec-maven-plugin:3.5.0:java -Dexec.mainClass=ee.ria.tara.clientimport.ClientImportRunner -Dexec.classpathScope=test
```

## Test tags

Tests are tagged (Spock `@Tag`) by the external dependency or feature they require, so subsets can be
excluded in environments where that dependency is not available. Tags are filtered at runtime with the
JUnit Platform tag filter (`-DexcludedGroups` to exclude, `-Dgroups` to run only the listed tags).

| Tag                      | Requires                                                                           |
|--------------------------|------------------------------------------------------------------------------------|
| `admin`                  | TARA admin service (institution and client management).                            |
| `monitoring`             | Monitoring/management endpoints reachable by the test.                             |
| `eidas`                  | eIDAS integration (foreign-country auth, eIDAS scopes/metadata).                   |
| `business-register`      | Business register integration (legal person authentication).                      |
| `ocspcrl`                | The OCSP/CRL service reachable (`POST /ocsp/*`).                                   |
| `ocspcrl-responder-cert` | The OCSP/CRL service's responder certificate (`test.ocspResponderCertPath`).       |
| `crl-reload`             | The OCSP/CRL service's CRL reload (`POST /actuator/crlreload`) on a single node.   |
| `specific-proxy-service` | The environment's Specific Proxy Service OIDC client (`test.specificProxyService.*`). |
| `email-notification`     | The admin service's secret-notification feature.                                  |
| `sid-device-link-mock`   | Smart-ID device-link mock service.                                                 |
| `ee-eid-test-pki`        | Estonian eID test PKI (OCSP/CRL revocation).                                       |
| `not-aws`                | Not supported by the AWS environments' setup; kept for on-prem.                    |

The `ocspcrl-responder-cert` and `crl-reload` tags are added on top of `ocspcrl`, so excluding `ocspcrl`
still excludes them.

This repository only defines the tags. Which tags to exclude in an environment is decided by that
environment's deployment configuration and passed to the test run as `-DexcludedGroups`. Tag names are
part of that contract: add new tags freely, but do not rename or remove existing ones without updating
the deployments that exclude them.

## Test reports

Surefire plugin generates reports in ../target/surefire-reports folder.

For a comprehensive report, Allure is required ([instructions for download](https://allurereport.org/docs/install/)).
To generate the report execute:

```bash
allure serve ./target/allure-results/
```

### Reading OCSP request/response

Some tests include OCSP request/response body that is attached to Allure report.
In dev-local they are also printed to stdout.
For other environments the approach is to download the file and decode it using openssl:

```
# Decoding OCSP request
openssl ocsp -reqin  <path to ocsp request file> -req_text  -noverify

# Decoding OCSP response
openssl ocsp -respin <path to ocsp response file> -resp_text -noverify
```
