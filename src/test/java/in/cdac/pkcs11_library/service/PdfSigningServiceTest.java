package in.cdac.pkcs11_library.service;

import in.cdac.pkcs11_library.model.PdfSignaturePlacement;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.COSDictionary;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.encryption.AccessPermission;
import org.apache.pdfbox.pdmodel.encryption.StandardProtectionPolicy;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.apache.pdfbox.pdmodel.interactive.form.PDSignatureField;
import org.apache.pdfbox.rendering.PDFRenderer;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.*;

class PdfSigningServiceTest {
    private static final Provider BC = new BouncyCastleProvider();
    private static KeyPair rsaKey;
    private static X509Certificate rsaCertificate;
    private final PdfSigningService service = new PdfSigningService();

    @BeforeAll
    static void createSigningIdentity() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        rsaKey = generator.generateKeyPair();
        rsaCertificate = certificate(rsaKey, Instant.now().minus(1, ChronoUnit.DAYS),
                Instant.now().plus(1, ChronoUnit.DAYS), KeyUsage.digitalSignature);
    }

    @Test
    void createsVerifiableDetachedCmsWithCertificateAndVisibleSignatureOnSelectedPage() throws Exception {
        byte[] original = pdf(0, false);
        byte[] result = sign(original, new PdfSignaturePlacement(1, 0.1, 0.2, 0.3, 0.1));
        assertArrayEquals(original, Arrays.copyOf(result, original.length), "Signing must append to the original PDF");
        try (PDDocument document = Loader.loadPDF(result)) {
            assertEquals(1, document.getSignatureDictionaries().size());
            PDSignature signature = document.getLastSignatureDictionary();
            assertEquals("ETSI.CAdES.detached", signature.getSubFilter());
            assertEquals("Test Token Signer", signature.getName());
            assertEquals(result.length, (long) signature.getByteRange()[2] + signature.getByteRange()[3]);
            PDSignatureField field = document.getSignatureFields().get(0);
            assertEquals(document.getPage(1).getCOSObject(), field.getWidgets().get(0).getPage().getCOSObject());
            CMSSignedData cms = cms(signature, result);
            assertTrue(verify(cms));
            assertEquals(1, cms.getCertificates().getMatches(null).size());
            assertNotNull(cms.getSignerInfos().getSigners().iterator().next().getSignedAttributes()
                    .get(PKCSObjectIdentifiers.id_aa_signingCertificateV2));
        }
    }

    @ParameterizedTest
    @CsvSource({
            "0,60,450,120,60,40,120",
            "90,100,90,40,180,60,80",
            "180,260,150,120,60,40,120",
            "270,300,390,40,180,60,80"
    })
    void placesVisibleSignatureUsingDisplayedPageCoordinates(int rotation, float expectedX, float expectedY,
                                                            float expectedWidth, float expectedHeight,
                                                            int displayX, int displayY) throws Exception {
        byte[] result = sign(pdf(rotation, false), new PdfSignaturePlacement(0, 0.1, 0.2, 0.3, 0.1));
        try (PDDocument document = Loader.loadPDF(result)) {
            PDRectangle rectangle = document.getSignatureFields().get(0).getWidgets().get(0).getRectangle();
            assertEquals(expectedX, rectangle.getLowerLeftX(), 0.01);
            assertEquals(expectedY, rectangle.getLowerLeftY(), 0.01);
            assertEquals(expectedWidth, rectangle.getWidth(), 0.01);
            assertEquals(expectedHeight, rectangle.getHeight(), 0.01);
            BufferedImage image = new PDFRenderer(document).renderImage(0);
            assertTrue(hasDarkPixel(image, displayX, displayY), "Certificate text must render inside the selected display position");
            assertTrue(verify(cms(document.getLastSignatureDictionary(), result)));
        }
    }

    @Test
    void detectsTamperedDocumentContent() throws Exception {
        byte[] result = sign(pdf(0, false), new PdfSignaturePlacement(0, 0.1, 0.2, 0.3, 0.1));
        try (PDDocument document = Loader.loadPDF(result)) {
            PDSignature signature = document.getLastSignatureDictionary();
            byte[] alteredContent = signature.getSignedContent(result);
            alteredContent[20] ^= 1;
            CMSSignedData altered = new CMSSignedData(new CMSProcessableByteArray(alteredContent),
                    signature.getContents(result));
            assertThrows(CMSException.class, () -> verify(altered));
        }
    }

    @Test
    void preservesExistingOrdinarySignatureWhenAddingAnother() throws Exception {
        byte[] first = sign(pdf(0, false), new PdfSignaturePlacement(0, 0.1, 0.2, 0.3, 0.1));
        byte[] second = sign(first, new PdfSignaturePlacement(1, 0.2, 0.3, 0.3, 0.1));
        assertArrayEquals(first, Arrays.copyOf(second, first.length));
        try (PDDocument document = Loader.loadPDF(second)) {
            assertEquals(2, document.getSignatureDictionaries().size());
            for (PDSignature signature : document.getSignatureDictionaries()) {
                assertTrue(verify(cms(signature, second)));
            }
        }
    }

    @Test
    void supportsEcSigningKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair ecKey = generator.generateKeyPair();
        X509Certificate certificate = certificate(ecKey, Instant.now().minus(1, ChronoUnit.DAYS),
                Instant.now().plus(1, ChronoUnit.DAYS), KeyUsage.digitalSignature);
        byte[] result = service.sign(pdf(0, false), ecKey.getPrivate(), new X509Certificate[]{certificate},
                Security.getProvider("SunEC"), new PdfSignaturePlacement(0, 0.1, 0.2, 0.3, 0.1));
        try (PDDocument document = Loader.loadPDF(result)) {
            SignerInformation signer = cms(document.getLastSignatureDictionary(), result).getSignerInfos().getSigners()
                    .iterator().next();
            assertTrue(signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(certificate)));
        }
    }

    @Test
    void rejectsInvalidPlacementAndMissingPage() throws Exception {
        byte[] input = pdf(0, false);
        assertThrows(IllegalArgumentException.class, () -> sign(input,
                new PdfSignaturePlacement(0, Double.NaN, 0.2, 0.3, 0.1)));
        assertThrows(IllegalArgumentException.class, () -> sign(input,
                new PdfSignaturePlacement(0, 0.9, 0.2, 0.3, 0.1)));
        assertThrows(IllegalArgumentException.class, () -> sign(input,
                new PdfSignaturePlacement(0, 0.1, 0.2, 0, 0.1)));
        assertThrows(IllegalArgumentException.class, () -> sign(input,
                new PdfSignaturePlacement(2, 0.1, 0.2, 0.3, 0.1)));
    }

    @Test
    void rejectsEncryptedPdf() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> sign(pdf(0, true),
                new PdfSignaturePlacement(0, 0.1, 0.2, 0.3, 0.1)));
    }

    @Test
    void rejectsExpiredAndEncryptionOnlyCertificates() throws Exception {
        X509Certificate expired = certificate(rsaKey, Instant.now().minus(2, ChronoUnit.DAYS),
                Instant.now().minus(1, ChronoUnit.DAYS), KeyUsage.digitalSignature);
        X509Certificate encryptionOnly = certificate(rsaKey, Instant.now().minus(1, ChronoUnit.DAYS),
                Instant.now().plus(1, ChronoUnit.DAYS), KeyUsage.keyEncipherment);
        byte[] input = pdf(0, false);
        for (X509Certificate certificate : new X509Certificate[]{expired, encryptionOnly}) {
            assertThrows(GeneralSecurityException.class, () -> service.sign(input, rsaKey.getPrivate(),
                    new X509Certificate[]{certificate}, Security.getProvider("SunRsaSign"),
                    new PdfSignaturePlacement(0, 0.1, 0.2, 0.3, 0.1)));
        }
    }

    @Test
    void rejectsCertifiedPdf() throws Exception {
        byte[] input;
        try (PDDocument document = Loader.loadPDF(pdf(0, false));
             ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            COSDictionary permissions = new COSDictionary();
            permissions.setItem(COSName.DOCMDP, new COSDictionary());
            document.getDocumentCatalog().getCOSObject().setItem(COSName.PERMS, permissions);
            document.save(output);
            input = output.toByteArray();
        }
        assertThrows(IllegalArgumentException.class, () -> sign(input,
                new PdfSignaturePlacement(0, 0.1, 0.2, 0.3, 0.1)));
    }

    private byte[] sign(byte[] pdf, PdfSignaturePlacement placement) throws Exception {
        return service.sign(pdf, rsaKey.getPrivate(), new X509Certificate[]{rsaCertificate},
                Security.getProvider("SunRsaSign"), placement);
    }

    private static CMSSignedData cms(PDSignature signature, byte[] pdf) throws Exception {
        return new CMSSignedData(new CMSProcessableByteArray(signature.getSignedContent(pdf)), signature.getContents(pdf));
    }

    private static boolean verify(CMSSignedData cms) throws Exception {
        return cms.getSignerInfos().getSigners().iterator().next()
                .verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(rsaCertificate));
    }

    private static byte[] pdf(int rotation, boolean encrypted) throws Exception {
        try (PDDocument document = new PDDocument(); ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            PDPage page = new PDPage(new PDRectangle(500, 700));
            page.setCropBox(new PDRectangle(20, 30, 400, 600));
            page.setRotation(rotation);
            document.addPage(page);
            document.addPage(new PDPage());
            if (encrypted) {
                document.protect(new StandardProtectionPolicy("owner-password", "", new AccessPermission()));
            }
            document.save(output);
            return output.toByteArray();
        }
    }

    private static X509Certificate certificate(KeyPair key, Instant notBefore, Instant notAfter, int keyUsage)
            throws Exception {
        X500Name subject = new X500Name("CN=Test Token Signer,O=Bridge Tests");
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(subject,
                new BigInteger(100, new java.security.SecureRandom()), Date.from(notBefore), Date.from(notAfter),
                subject, key.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(keyUsage));
        String algorithm = "EC".equals(key.getPrivate().getAlgorithm()) ? "SHA256withECDSA" : "SHA256withRSA";
        return new JcaX509CertificateConverter().setProvider(BC).getCertificate(builder.build(
                new JcaContentSignerBuilder(algorithm).setProvider(BC).build(key.getPrivate())));
    }

    private static boolean hasDarkPixel(BufferedImage image, int x, int y) {
        for (int scanY = Math.max(0, y + 3); scanY <= Math.min(image.getHeight() - 1, y + 20); scanY++) {
            for (int scanX = Math.max(0, x + 3); scanX <= Math.min(image.getWidth() - 1, x + 40); scanX++) {
                int pixel = image.getRGB(scanX, scanY);
                if (((pixel >> 16) & 0xff) < 180 && ((pixel >> 8) & 0xff) < 180 && (pixel & 0xff) < 180) {
                    return true;
                }
            }
        }
        return false;
    }
}
