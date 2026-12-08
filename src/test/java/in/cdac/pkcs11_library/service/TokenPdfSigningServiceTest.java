package in.cdac.pkcs11_library.service;

import in.cdac.pkcs11_library.dto.TokenSigningDtos.*;
import in.cdac.pkcs11_library.model.PdfSignaturePlacement;
import in.cdac.pkcs11_library.model.SignatureAppearance;
import in.cdac.pkcs11_library.model.TokenInfo;
import in.cdac.pkcs11_library.model.TokenSigningSession;
import in.cdac.pkcs11_library.model.Vendor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import javax.security.auth.x500.X500Principal;
import java.io.IOException;
import java.math.BigInteger;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Collections;
import java.util.Date;
import java.util.List;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class TokenPdfSigningServiceTest {
    private static final String ORIGIN = "http://localhost:3000";
    private final VendorScannerService scanner = mock(VendorScannerService.class);
    private final TokenSessionFactory factory = mock(TokenSessionFactory.class);
    private final PdfSigningService signer = mock(PdfSigningService.class);
    private final SessionService legacy = mock(SessionService.class);
    private final TokenSigningSession session = mock(TokenSigningSession.class);
    private final KeyStore store = mock(KeyStore.class);
    private final X509Certificate certificate = mock(X509Certificate.class);
    private final PrivateKey key = mock(PrivateKey.class);
    private final Provider provider = mock(Provider.class);
    private final MutableClock clock = new MutableClock();
    private final TokenInfo token = new TokenInfo(new Vendor("Test token", "C:/drivers/test-token.dll"),
            7, "Test token", "Test vendor", "USB", "12345");
    private TokenPdfSigningService service;

    @BeforeEach
    void setUp() throws Exception {
        service = new TokenPdfSigningService(scanner, factory, signer, legacy, clock, 180, 20 * 1024 * 1024);
        when(scanner.scan()).thenReturn(List.of(token));
        when(factory.open(eq(token), any(char[].class))).thenReturn(session);
        when(session.getKeyStore()).thenReturn(store);
        when(session.getProvider()).thenReturn(provider);
        when(store.aliases()).thenAnswer(invocation -> Collections.enumeration(List.of("signing-key")));
        when(store.isKeyEntry("signing-key")).thenReturn(true);
        when(store.getCertificate("signing-key")).thenReturn(certificate);
        when(store.getCertificateChain("signing-key")).thenReturn(new X509Certificate[]{certificate});
        when(store.getKey("signing-key", null)).thenReturn(key);
        PublicKey publicKey = mock(PublicKey.class);
        when(publicKey.getAlgorithm()).thenReturn("RSA");
        when(certificate.getPublicKey()).thenReturn(publicKey);
        when(certificate.getEncoded()).thenReturn(new byte[]{1, 2, 3});
        when(certificate.getSubjectX500Principal()).thenReturn(new X500Principal("CN=Test Signer,O=Example"));
        when(certificate.getIssuerX500Principal()).thenReturn(new X500Principal("CN=Test Issuer"));
        when(certificate.getSerialNumber()).thenReturn(BigInteger.ONE);
        when(certificate.getNotBefore()).thenReturn(Date.from(clock.instant().minusSeconds(60)));
        when(certificate.getNotAfter()).thenReturn(Date.from(clock.instant().plusSeconds(3600)));
        when(certificate.getBasicConstraints()).thenReturn(-1);
        when(certificate.getKeyUsage()).thenReturn(new boolean[]{true, false});
    }

    @Test
    void discoveryIssuesOpaqueOriginBoundIdsInsteadOfDriverPaths() {
        ConnectedToken found = service.tokens(ORIGIN).tokens().get(0);
        assertThat(found.id()).isNotBlank().doesNotContain("drivers", ".dll")
                .matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
        assertThat(found.serialNumber()).isEqualTo("12345");
        assertThat(found.vendorName()).isEqualTo("Test token");
    }

    @Test
    void loginClearsPinAndListsCertificateIdentity() {
        char[] pin = "123456".toCharArray();
        LoginResponse response = service.login(ORIGIN, new LoginRequest(discover(), pin));
        assertThat(pin).containsOnly('\0');
        assertThat(response.sessionId()).isNotBlank();
        assertThat(response.certificates()).singleElement().satisfies(cert -> {
            assertThat(cert.commonName()).isEqualTo("Test Signer");
            assertThat(cert.valid()).isTrue();
            assertThat(cert.issuer()).isEqualTo("CN=Test Issuer");
        });
        assertThat(service.hasActiveSession()).isTrue();
    }

    @Test
    void foreignOriginCannotUseDiscoveredTokenAndPinIsStillCleared() {
        char[] pin = "123456".toCharArray();
        String tokenId = discover();
        assertStatus(HttpStatus.BAD_REQUEST, () -> service.login("https://other.example", new LoginRequest(tokenId, pin)));
        assertThat(pin).containsOnly('\0');
        verifyNoInteractions(factory);
    }

    @Test
    void expiredSelectionRequiresRefreshWithoutTouchingHardware() {
        String tokenId = discover();
        clock.advance(121);
        assertStatus(HttpStatus.BAD_REQUEST, () -> service.login(ORIGIN, new LoginRequest(tokenId, "123".toCharArray())));
        verifyNoInteractions(factory);
    }

    @Test
    void incorrectPinDoesNotRetryAndDoesNotExposeUnderlyingException() throws Exception {
        when(factory.open(any(), any())).thenThrow(new IOException("driver secret", new IOException("CKR_PIN_INCORRECT")));
        char[] pin = "bad-pin".toCharArray();
        String tokenId = discover();
        assertThatThrownBy(() -> service.login(ORIGIN, new LoginRequest(tokenId, pin)))
                .isInstanceOf(TokenSigningException.class).hasMessageContaining("PIN is incorrect").hasMessageNotContaining("driver secret");
        assertThat(pin).containsOnly('\0');
        assertThat(service.hasActiveSession()).isFalse();
        verify(factory).open(eq(token), any());
    }

    @Test
    void certificateEnumerationFailureClosesOpenedLogin() throws Exception {
        when(store.aliases()).thenThrow(new java.security.KeyStoreException("unavailable"));
        String tokenId = discover();
        assertStatus(HttpStatus.BAD_REQUEST, () -> service.login(ORIGIN, new LoginRequest(tokenId, "123".toCharArray())));
        verify(session).close();
        assertThat(service.hasActiveSession()).isFalse();
    }

    @Test
    void expiredAndEncryptionOnlyCertificatesAreIneligible() {
        when(certificate.getNotAfter()).thenReturn(Date.from(clock.instant().minusSeconds(1)));
        LoginResponse response = login();
        assertThat(response.certificates().get(0).valid()).isFalse();
        assertThat(response.certificates().get(0).reason()).contains("expired");
        service.logout(ORIGIN, response.sessionId());
        when(certificate.getNotAfter()).thenReturn(Date.from(clock.instant().plusSeconds(3600)));
        when(certificate.getKeyUsage()).thenReturn(new boolean[]{false, false, true});
        assertThat(login().certificates().get(0).valid()).isFalse();
    }

    @Test
    void caCertificateCannotBeSelectedForEndUserSigning() {
        when(certificate.getBasicConstraints()).thenReturn(0);
        SigningCertificate result = login().certificates().get(0);
        assertThat(result.valid()).isFalse();
        assertThat(result.reason()).contains("CA certificate");
    }

    @Test
    void signUsesBoundCertificateAndClosesSessionAndCannotReplay() throws Exception {
        LoginResponse response = login();
        byte[] pdf = "%PDF-example".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] signed = "%PDF-signed".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        PdfSignaturePlacement placement = new PdfSignaturePlacement(0, .1, .2, .3, .15);
        when(signer.sign(eq(pdf), eq(key), any(X509Certificate[].class), eq(provider), eq(List.of(placement)), any(SignatureAppearance.class))).thenReturn(signed);
        assertThat(service.sign(ORIGIN, response.sessionId(), "signing-key", pdf, placement)).isSameAs(signed);
        verify(session).close();
        verify(signer).sign(eq(pdf), eq(key), argThat(chain -> chain.length == 1 && chain[0] == certificate), eq(provider), eq(List.of(placement)), eq(SignatureAppearance.defaultAppearance()));
        assertStatus(HttpStatus.UNAUTHORIZED, () -> service.sign(ORIGIN, response.sessionId(), "signing-key", pdf, placement));
    }

    @Test
    void foreignOriginOrSecretCannotSignOrCancelLegitimateSession() {
        LoginResponse response = login();
        assertStatus(HttpStatus.UNAUTHORIZED, () -> service.logout("http://127.0.0.1:3000", response.sessionId()));
        assertStatus(HttpStatus.UNAUTHORIZED, () -> service.sign(ORIGIN, "wrong-secret", "signing-key", new byte[]{1}, placement()));
        assertThat(service.hasActiveSession()).isTrue();
        verify(session, never()).close();
        verifyNoInteractions(signer);
    }

    @Test
    void invalidAliasClosesSessionWithoutSigning() {
        LoginResponse response = login();
        assertStatus(HttpStatus.BAD_REQUEST, () -> service.sign(ORIGIN, response.sessionId(), "another-key", new byte[]{1}, placement()));
        verify(session).close();
        verifyNoInteractions(signer);
    }

    @Test
    void changedCertificateCannotBeSigned() throws Exception {
        LoginResponse response = login();
        when(certificate.getEncoded()).thenReturn(new byte[]{9, 8, 7});
        assertStatus(HttpStatus.CONFLICT, () -> service.sign(ORIGIN, response.sessionId(), "signing-key", new byte[]{1}, placement()));
        verify(session).close();
        verifyNoInteractions(signer);
    }

    @Test
    void signingFailureClosesSessionAndReturnsSafeError() throws Exception {
        LoginResponse response = login();
        when(signer.sign(any(), any(), any(), any(), any(List.class), any(SignatureAppearance.class))).thenThrow(new IOException("private filesystem details"));
        assertThatThrownBy(() -> service.sign(ORIGIN, response.sessionId(), "signing-key", new byte[]{1}, placement()))
                .isInstanceOf(TokenSigningException.class).hasMessageContaining("PDF could not be signed").hasMessageNotContaining("private filesystem");
        verify(session).close();
    }

    @Test
    void abandonedSessionExpiresAndLogoutIsIdempotent() {
        LoginResponse response = login();
        clock.advance(181);
        service.expireSessions();
        assertThat(service.hasActiveSession()).isFalse();
        service.logout(ORIGIN, response.sessionId());
        verify(session, times(1)).close();
        assertThat(service.tokens(ORIGIN).tokens()).hasSize(1);
    }

    @Test
    void conflictingJobsAndLegacySessionsAreRejected() {
        login();
        assertStatus(HttpStatus.CONFLICT, () -> service.tokens(ORIGIN));
        service.shutdown();
        when(legacy.isLoggedIn()).thenReturn(true);
        assertStatus(HttpStatus.CONFLICT, () -> service.tokens(ORIGIN));
        verifyNoInteractions(signer);
    }

    @Test
    void batchAppearanceUsesOneBoundSigningOperationAndOneSession() throws Exception {
        LoginResponse response = login();
        List<PdfSignaturePlacement> placements = List.of(placement(), new PdfSignaturePlacement(1, .2, .4, .3, .15));
        SignatureAppearance appearance = new SignatureAppearance(new byte[]{1, 2, 3}, false);
        byte[] pdf = new byte[]{4, 5, 6};
        byte[] signed = new byte[]{7, 8, 9};
        when(signer.sign(eq(pdf), eq(key), any(X509Certificate[].class), eq(provider), eq(placements), eq(appearance))).thenReturn(signed);
        assertThat(service.sign(ORIGIN, response.sessionId(), "signing-key", pdf, placements, appearance)).isEqualTo(signed);
        verify(signer).sign(eq(pdf), eq(key), any(X509Certificate[].class), eq(provider), eq(placements), eq(appearance));
        verify(session).close();
    }

    @Test
    void invalidPlacementListCannotReadPrivateKey() throws Exception {
        LoginResponse response = login();
        assertStatus(HttpStatus.BAD_REQUEST, () -> service.sign(ORIGIN, response.sessionId(), "signing-key", new byte[]{1},
                List.of(), SignatureAppearance.defaultAppearance()));
        verify(store, never()).getKey(anyString(), any());
        verifyNoInteractions(signer);
        verify(session).close();
    }

    private String discover() { return service.tokens(ORIGIN).tokens().get(0).id(); }
    private LoginResponse login() { return service.login(ORIGIN, new LoginRequest(discover(), "123456".toCharArray())); }
    private PdfSignaturePlacement placement() { return new PdfSignaturePlacement(0, .1, .2, .3, .15); }

    private static void assertStatus(HttpStatus status, Runnable action) {
        assertThatThrownBy(action::run).isInstanceOfSatisfying(TokenSigningException.class,
                error -> assertThat(error.getStatus()).isEqualTo(status));
    }

    private static final class MutableClock extends Clock {
        private Instant current = Instant.parse("2026-12-07T06:00:00Z");
        void advance(long seconds) { current = current.plusSeconds(seconds); }
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return current; }
    }
}
