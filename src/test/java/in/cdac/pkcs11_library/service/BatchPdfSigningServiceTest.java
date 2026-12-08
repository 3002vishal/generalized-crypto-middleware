package in.cdac.pkcs11_library.service;

import in.cdac.pkcs11_library.model.PdfSignaturePlacement;
import in.cdac.pkcs11_library.model.SignatureAppearance;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotation;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.apache.pdfbox.rendering.PDFRenderer;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.imageio.ImageIO;
import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class BatchPdfSigningServiceTest {
    private static final Provider BC = new BouncyCastleProvider();
    private static KeyPair key;
    private static X509Certificate certificate;
    private final PdfSigningService service = new PdfSigningService();

    @BeforeAll
    static void identity() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        key = generator.generateKeyPair();
        certificate = certificate(key);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 90, 180, 270})
    void placesTransparentImageOnSeveralPagesAndTwiceOnOnePageWithOneDigitalSignature(int rotation) throws Exception {
        List<PdfSignaturePlacement> placements = List.of(
                new PdfSignaturePlacement(1, .1, .2, .3, .2),
                new PdfSignaturePlacement(0, .1, .2, .3, .2),
                new PdfSignaturePlacement(0, .55, .6, .2, .15));
        byte[] original = pdf(rotation, true);
        byte[] result = sign(original, placements, new SignatureAppearance(image("png", 100, 50), false));
        assertArrayEquals(original, Arrays.copyOf(result, original.length));
        try (PDDocument document = Loader.loadPDF(result)) {
            assertEquals(1, document.getSignatureDictionaries().size());
            assertEquals(1, document.getSignatureFields().size());
            assertEquals(1, document.getSignatureFields().get(0).getWidgets().size());
            assertEquals(2, document.getPage(0).getAnnotations().size());
            assertEquals(1, document.getPage(1).getAnnotations().size());
            assertTrue(verify(document.getLastSignatureDictionary(), result, certificate));
            PDFRenderer renderer = new PDFRenderer(document);
            for (PdfSignaturePlacement placement : placements) {
                BufferedImage rendered = renderer.renderImage(placement.pageNumber());
                int centerX = (int) ((placement.percentX() + placement.percentWidth() / 2) * rendered.getWidth());
                int centerY = (int) ((placement.percentY() + placement.percentHeight() / 2) * rendered.getHeight());
                Color center = new Color(rendered.getRGB(centerX, centerY));
                assertTrue(center.getRed() > 200 && center.getBlue() < 50, "Uploaded image must render at every selected location");
                int cornerX = (int) (placement.percentX() * rendered.getWidth()) + 1;
                int cornerY = (int) (placement.percentY() * rendered.getHeight()) + 1;
                Color corner = new Color(rendered.getRGB(cornerX, cornerY));
                assertTrue(corner.getBlue() > 200 && corner.getRed() < 50, "Transparent pixels and border-free padding must reveal original PDF content");
            }
            for (int page = 0; page < document.getNumberOfPages(); page++) {
                for (PDAnnotation annotation : document.getPage(page).getAnnotations()) {
                    assertTrue(annotation.isReadOnly());
                    assertTrue(annotation.isLocked());
                    assertTrue(annotation.isPrinted());
                    assertEquals(0, annotation.getBorder().getInt(2));
                }
            }
            // One shared image object, reused by all visible appearances (including alpha mask).
            assertNotNull(document.getPage(0).getAnnotations().get(0).getNormalAppearanceStream().getResources());
        }
    }

    @Test
    void imageWithDetailsRetainsCertificateTextWhileImageOnlyOmitsIt() throws Exception {
        byte[] uploaded = image("png", 100, 50);
        List<PdfSignaturePlacement> placements = List.of(new PdfSignaturePlacement(0, .1, .1, .6, .3));
        byte[] withDetails = sign(pdf(0, false), placements, new SignatureAppearance(uploaded, true));
        byte[] imageOnly = sign(pdf(0, false), placements, new SignatureAppearance(uploaded, false));
        try (PDDocument first = Loader.loadPDF(withDetails); PDDocument second = Loader.loadPDF(imageOnly)) {
            String detailedStream = new String(first.getSignatureFields().get(0).getWidgets().get(0)
                    .getNormalAppearanceStream().getContents().readAllBytes(), java.nio.charset.StandardCharsets.ISO_8859_1);
            String imageStream = new String(second.getSignatureFields().get(0).getWidgets().get(0)
                    .getNormalAppearanceStream().getContents().readAllBytes(), java.nio.charset.StandardCharsets.ISO_8859_1);
            assertTrue(detailedStream.contains("Batch Test Signer"));
            assertFalse(imageStream.contains("Batch Test Signer"));
            assertEquals("Batch Test Signer", second.getLastSignatureDictionary().getName(), "Certificate identity remains authoritative for image-only appearance");
        }
    }

    @Test
    void acceptsJpegAndMaintainsImageAspectRatioWithoutStretching() throws Exception {
        byte[] result = sign(pdf(0, false), List.of(new PdfSignaturePlacement(0, .1, .2, .3, .2)),
                new SignatureAppearance(image("jpeg", 200, 50), false));
        try (PDDocument document = Loader.loadPDF(result)) {
            BufferedImage rendered = new PDFRenderer(document).renderImage(0);
            // Displayed box120x120 contains a120x30 image, centered vertically.
            Color center = new Color(rendered.getRGB(100, 180));
            assertTrue(center.getRed() > 180 && center.getGreen() < 80);
            assertEquals(Color.WHITE.getRGB(), rendered.getRGB(100, 135));
            assertTrue(verify(document.getLastSignatureDictionary(), result, certificate));
        }
    }

    @Test
    void batchSigningPreservesEarlierSignatureBytesAndIntegrity() throws Exception {
        byte[] first = sign(pdf(0, false), List.of(new PdfSignaturePlacement(0, .1, .2, .3, .1)), SignatureAppearance.defaultAppearance());
        byte[] second = sign(first, List.of(new PdfSignaturePlacement(0, .55, .6, .2, .1),
                new PdfSignaturePlacement(1, .1, .2, .3, .1)), new SignatureAppearance(image("png", 100, 50), false));
        assertArrayEquals(first, Arrays.copyOf(second, first.length));
        try (PDDocument document = Loader.loadPDF(second)) {
            assertEquals(2, document.getSignatureDictionaries().size());
            for (PDSignature signature : document.getSignatureDictionaries()) assertTrue(verify(signature, second, certificate));
        }
    }

    @Test
    void supportsEcBatchSigning() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair ec = generator.generateKeyPair();
        X509Certificate ecCertificate = certificate(ec);
        byte[] result = service.sign(pdf(0, false), ec.getPrivate(), new X509Certificate[]{ecCertificate}, Security.getProvider("SunEC"),
                List.of(new PdfSignaturePlacement(0, .1, .2, .3, .1), new PdfSignaturePlacement(1, .1, .2, .3, .1)),
                SignatureAppearance.defaultAppearance());
        try (PDDocument document = Loader.loadPDF(result)) {
            assertEquals(1, document.getSignatureDictionaries().size());
            assertTrue(verify(document.getLastSignatureDictionary(), result, ecCertificate));
        }
    }

    @Test
    void rejectsMalformedUnsupportedAndOversizedImagesWithoutTokenSigning() throws Exception {
        byte[] pdf = pdf(0, false);
        Provider untouched = mock(Provider.class);
        List<PdfSignaturePlacement> placement = List.of(new PdfSignaturePlacement(0, .1, .2, .3, .1));
        assertThrows(IllegalArgumentException.class, () -> service.sign(pdf, key.getPrivate(), new X509Certificate[]{certificate}, untouched,
                placement, new SignatureAppearance("not an image".getBytes(), false)));
        assertThrows(IllegalArgumentException.class, () -> service.sign(pdf, key.getPrivate(), new X509Certificate[]{certificate}, untouched,
                placement, new SignatureAppearance(image("gif", 100, 50), false)));
        assertThrows(IllegalArgumentException.class, () -> new SignatureAppearance(new byte[SignatureAppearance.MAX_IMAGE_BYTES + 1], true));
        assertThrows(IllegalArgumentException.class, () -> service.sign(pdf, key.getPrivate(), new X509Certificate[]{certificate}, untouched,
                placement, new SignatureAppearance(image("png", 4097, 1), false)));
        assertThrows(IllegalArgumentException.class, () -> service.sign(pdf, key.getPrivate(), new X509Certificate[]{certificate}, untouched,
                placement, new SignatureAppearance(null, false)));
        verifyNoInteractions(untouched);
    }

    @Test
    void rejectsInvalidBatchBeforeAnyTokenOperation() throws Exception {
        byte[] pdf = pdf(0, false);
        Provider untouched = mock(Provider.class);
        PdfSignaturePlacement valid = new PdfSignaturePlacement(0, .1, .2, .3, .1);
        List<List<PdfSignaturePlacement>> bad = Arrays.asList(Collections.emptyList(), Collections.nCopies(101, valid),
                Arrays.asList(valid, null), List.of(valid, new PdfSignaturePlacement(2, .1, .2, .3, .1)),
                List.of(valid, new PdfSignaturePlacement(1, Double.NaN, .2, .3, .1)));
        for (List<PdfSignaturePlacement> placements : bad) {
            assertThrows(IllegalArgumentException.class, () -> service.sign(pdf, key.getPrivate(), new X509Certificate[]{certificate}, untouched,
                    placements, SignatureAppearance.defaultAppearance()));
        }
        verifyNoInteractions(untouched);
    }

    private byte[] sign(byte[] original, List<PdfSignaturePlacement> placements, SignatureAppearance appearance) throws Exception {
        return service.sign(original, key.getPrivate(), new X509Certificate[]{certificate}, Security.getProvider("SunRsaSign"), placements, appearance);
    }

    private static boolean verify(PDSignature signature, byte[] pdf, X509Certificate cert) throws Exception {
        CMSSignedData cms = new CMSSignedData(new CMSProcessableByteArray(signature.getSignedContent(pdf)), signature.getContents(pdf));
        return cms.getSignerInfos().getSigners().iterator().next().verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(BC).build(cert));
    }

    private static byte[] pdf(int rotation, boolean blue) throws Exception {
        try (PDDocument document = new PDDocument(); ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            for (int index = 0; index < 2; index++) {
                PDPage page = new PDPage(new PDRectangle(500, 700));
                page.setCropBox(new PDRectangle(20, 30, 400, 600));
                page.setRotation(index == 0 ? rotation : 0);
                document.addPage(page);
                if (blue) {
                    try (PDPageContentStream content = new PDPageContentStream(document, page)) {
                        content.setNonStrokingColor(Color.BLUE);
                        content.addRect(0, 0, 500, 700);
                        content.fill();
                    }
                }
            }
            document.save(output);
            return output.toByteArray();
        }
    }

    private static byte[] image(String format, int width, int height) throws Exception {
        boolean alpha = format.equals("png") || format.equals("gif");
        BufferedImage image = new BufferedImage(width, height, alpha ? BufferedImage.TYPE_INT_ARGB : BufferedImage.TYPE_INT_RGB);
        Graphics2D graphics = image.createGraphics();
        try {
            if (!alpha) { graphics.setColor(Color.WHITE); graphics.fillRect(0, 0, width, height); }
            graphics.setColor(Color.RED);
            graphics.fillRect(width / 5, height / 5, width * 3 / 5, height * 3 / 5);
        } finally { graphics.dispose(); }
        try (ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            assertTrue(ImageIO.write(image, format, output));
            return output.toByteArray();
        }
    }

    private static X509Certificate certificate(KeyPair pair) throws Exception {
        X500Name name = new X500Name("CN=Batch Test Signer,O=Bridge Tests");
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name,
                BigInteger.valueOf(Math.abs(System.nanoTime())), Date.from(Instant.now().minusSeconds(3600)),
                Date.from(Instant.now().plusSeconds(3600)), name, pair.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        String algorithm = pair.getPrivate().getAlgorithm().equals("EC") ? "SHA256withECDSA" : "SHA256withRSA";
        return new JcaX509CertificateConverter().setProvider(BC).getCertificate(builder.build(
                new JcaContentSignerBuilder(algorithm).setProvider(BC).build(pair.getPrivate())));
    }
}
