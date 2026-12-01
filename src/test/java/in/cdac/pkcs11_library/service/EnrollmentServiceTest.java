package in.cdac.pkcs11_library.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import in.cdac.pkcs11_library.model.SessionInfo;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.MockedStatic;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.test.web.client.RequestMatcher;
import org.springframework.web.client.RestClient;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Security;
import java.util.Map;

import static in.cdac.pkcs11_library.service.CSRServiceTest.assertCsrContainsEmail;
import static in.cdac.pkcs11_library.service.CSRServiceTest.assertCsrHasNoRequestedExtensions;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class EnrollmentServiceTest {

    private static final String ALIAS = "email-certificate";
    private static final Map<String, String> SERVICE_ROLES = Map.of("Test Service", "USER");
    private static KeyPair keyPair;
    private KeyPairService keyPairService;
    private SessionService sessionService;
    private KeyStore keyStore;
    private EnrollmentService service;
    private MockRestServiceServer ca;

    @BeforeAll
    static void generateSoftwareKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        keyPair = generator.generateKeyPair();
    }

    @BeforeEach
    void setUp() {
        keyPairService = mock(KeyPairService.class);
        sessionService = mock(SessionService.class);
        keyStore = mock(KeyStore.class);

        RestClient.Builder builder = RestClient.builder();
        ca = MockRestServiceServer.bindTo(builder).build();
        try (MockedStatic<RestClient> restClients = mockStatic(RestClient.class)) {
            restClients.when(RestClient::builder).thenReturn(builder);
            service = new EnrollmentService(keyPairService, sessionService);
        }
    }

    @Test
    void sendsSignedCsrWithEmailSanToCa() throws Exception {
        prepareSoftwareSession();
        expectCaRequest("user@example.com");

        assertThatThrownBy(() -> enroll("  user@example.com  "))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("CA enrollment failed: Test CA rejected request");

        ca.verify();
        verify(keyPairService).generateKeyPair(ALIAS);
        verifyNoInteractions(keyStore);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    void sendsCsrWithoutRequestedExtensionsWhenEmailIsNotProvided(String email) throws Exception {
        prepareSoftwareSession();
        expectCaRequest(null);

        assertThatThrownBy(() -> enroll(email))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("CA enrollment failed: Test CA rejected request");

        ca.verify();
        verifyNoInteractions(keyStore);
    }

    @ParameterizedTest
    @ValueSource(strings = {"invalid-email", "user@@example.com", "user @example.com", "user@ex\u00e4mple.com"})
    void rejectsInvalidEmailBeforeAccessingSessionOrGeneratingKeys(String email) {
        assertThatThrownBy(() -> enroll(email)).isInstanceOf(IllegalArgumentException.class);
        verifyNoInteractions(keyPairService, sessionService, keyStore);
    }

    private void prepareSoftwareSession() throws Exception {
        SessionInfo session = new SessionInfo();
        session.setProvider(Security.getProvider("SunRsaSign"));
        session.setKeyStore(keyStore);
        when(sessionService.getSession()).thenReturn(session);
        when(keyPairService.generateKeyPair(ALIAS)).thenReturn(keyPair);
    }

    private String enroll(String email) throws Exception {
        return service.enroll(ALIAS, "Test User", "CDAC", "IT", "Pune",
                "Maharashtra", "IN", email, SERVICE_ROLES);
    }

    private void expectCaRequest(String expectedEmail) {
        ca.expect(requestTo("http://localhost:5000/api/enroll"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(assertEnrollmentPayload(expectedEmail))
                .andRespond(withSuccess("""
                        {"success": false, "error": "Test CA rejected request"}
                        """, MediaType.APPLICATION_JSON));
    }

    private RequestMatcher assertEnrollmentPayload(String expectedEmail) {
        return request -> {
            JsonNode payload = new ObjectMapper().readTree(((MockClientHttpRequest) request).getBodyAsString());
            assertThat(payload.get("username").asText()).isEqualTo(ALIAS);
            assertThat(payload.get("serviceRoles").get("Test Service").asText()).isEqualTo("USER");
            String pem = payload.get("csr").asText();
            try {
                if (expectedEmail == null) {
                    assertCsrHasNoRequestedExtensions(pem, keyPair.getPublic());
                } else {
                    assertCsrContainsEmail(pem, expectedEmail, keyPair.getPublic());
                }
            } catch (Exception exception) {
                throw new AssertionError("Unable to parse and verify the CSR sent to the CA", exception);
            }
        };
    }
}
