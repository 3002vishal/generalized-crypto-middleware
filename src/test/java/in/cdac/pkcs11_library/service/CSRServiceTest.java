package in.cdac.pkcs11_library.service;

import in.cdac.pkcs11_library.dto.CSRResponse;
import org.bouncycastle.asn1.ASN1IA5String;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.StringReader;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class CSRServiceTest {

    private static final String ALIAS = "email-certificate";
    private static KeyPair keyPair;
    private KeyPairService keyPairService;
    private CSRService service;

    @BeforeAll
    static void generateSoftwareKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        keyPair = generator.generateKeyPair();
    }

    @BeforeEach
    void setUp() {
        keyPairService = mock(KeyPairService.class);
        service = new CSRService(keyPairService);
    }

    @Test
    void includesTrimmedEmailSanAndValidSignature() throws Exception {
        when(keyPairService.generateKeyPair(ALIAS)).thenReturn(keyPair);

        CSRResponse result = generateCsr("  user@example.com  ");

        assertThat(result.getAlias()).isEqualTo(ALIAS);
        assertCsrContainsEmail(result.getCsr(), "user@example.com", keyPair.getPublic());
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   "})
    void omitsRequestedExtensionsWhenEmailIsNotProvided(String email) throws Exception {
        when(keyPairService.generateKeyPair(ALIAS)).thenReturn(keyPair);

        CSRResponse result = generateCsr(email);

        assertCsrHasNoRequestedExtensions(result.getCsr(), keyPair.getPublic());
    }

    @ParameterizedTest
    @ValueSource(strings = {"invalid-email", "user@@example.com", "user @example.com", "user@ex\u00e4mple.com"})
    void rejectsInvalidEmailBeforeGeneratingTokenKeys(String email) {
        assertThatThrownBy(() -> generateCsr(email))
                .isInstanceOf(IllegalArgumentException.class);
        verifyNoInteractions(keyPairService);
    }

    private CSRResponse generateCsr(String email) throws Exception {
        return service.generateCSR(ALIAS, "Test User", "CDAC", "IT", "Pune",
                "Maharashtra", "IN", email);
    }

    static void assertCsrContainsEmail(String pem, String email, PublicKey publicKey) throws Exception {
        PKCS10CertificationRequest csr = parseCsr(pem);
        assertThat(csr.isSignatureValid(new JcaContentVerifierProviderBuilder().build(publicKey)))
                .isTrue();

        Attribute[] requests = csr.getAttributes(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest);
        assertThat(requests).hasSize(1);
        assertThat(requests[0].getAttrValues().size()).isEqualTo(1);

        Extensions extensions = Extensions.getInstance(requests[0].getAttrValues().getObjectAt(0));
        Extension san = extensions.getExtension(Extension.subjectAlternativeName);
        assertThat(san).isNotNull();
        assertThat(san.isCritical()).isFalse();

        GeneralName[] names = GeneralNames.getInstance(san.getParsedValue()).getNames();
        assertThat(names).hasSize(1);
        assertThat(names[0].getTagNo()).isEqualTo(GeneralName.rfc822Name);
        assertThat(ASN1IA5String.getInstance(names[0].getName()).getString()).isEqualTo(email);
    }

    static void assertCsrHasNoRequestedExtensions(String pem, PublicKey publicKey) throws Exception {
        PKCS10CertificationRequest csr = parseCsr(pem);
        assertThat(csr.isSignatureValid(new JcaContentVerifierProviderBuilder().build(publicKey)))
                .isTrue();
        assertThat(csr.getAttributes(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest)).isEmpty();
    }

    private static PKCS10CertificationRequest parseCsr(String pem) throws Exception {
        try (PEMParser parser = new PEMParser(new StringReader(pem))) {
            Object parsed = parser.readObject();
            assertThat(parsed).isInstanceOf(PKCS10CertificationRequest.class);
            return (PKCS10CertificationRequest) parsed;
        }
    }
}
