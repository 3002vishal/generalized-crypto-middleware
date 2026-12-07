package in.cdac.pkcs11_library.service;

import in.cdac.pkcs11_library.model.PdfSignaturePlacement;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.COSArray;
import org.apache.pdfbox.cos.COSDictionary;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.PDResources;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDFont;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotationWidget;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAppearanceDictionary;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAppearanceStream;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.ExternalSigningSupport;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureOptions;
import org.apache.pdfbox.pdmodel.interactive.form.PDSignatureField;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.ess.ESSCertIDv2;
import org.bouncycastle.asn1.ess.SigningCertificateV2;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.CMSTypedData;
import org.bouncycastle.cms.DefaultSignedAttributeTableGenerator;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.springframework.stereotype.Service;

import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import java.awt.geom.AffineTransform;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.cert.X509Certificate;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.Calendar;
import java.util.Hashtable;
import java.util.List;

/** Prepares and signs a PDF locally. The supplied private key can remain inside a PKCS#11 token. */
@Service
public class PdfSigningService {
    private static final Provider SOFTWARE_CRYPTO = new BouncyCastleProvider();
    private static final int SIGNATURE_SPACE = 64 * 1024;

    public byte[] sign(byte[] pdfBytes, PrivateKey privateKey, X509Certificate[] certificateChain,
                       Provider tokenProvider, PdfSignaturePlacement placement)
            throws IOException, GeneralSecurityException {
        if (pdfBytes == null || pdfBytes.length == 0) {
            throw new IllegalArgumentException("Upload a PDF first.");
        }
        if (placement == null) {
            throw new IllegalArgumentException("Choose a signature position.");
        }
        placement.validate();
        if (privateKey == null || tokenProvider == null || certificateChain == null
                || certificateChain.length == 0 || Arrays.stream(certificateChain).anyMatch(c -> c == null)) {
            throw new GeneralSecurityException("The selected certificate does not have an available signing key.");
        }
        X509Certificate signerCertificate = certificateChain[0];
        validateCertificate(signerCertificate);
        String algorithm = signatureAlgorithm(privateKey.getAlgorithm());
        String signerName = certificateName(signerCertificate);
        byte[] signedPdf;
        try (PDDocument document = Loader.loadPDF(pdfBytes);
             SignatureOptions options = new SignatureOptions();
             ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            if (document.isEncrypted()) {
                throw new IllegalArgumentException("Encrypted PDFs are not supported. Upload an unencrypted copy.");
            }
            if (placement.pageNumber() >= document.getNumberOfPages()) {
                throw new IllegalArgumentException("The selected signature page does not exist.");
            }
            rejectCertificationRestrictions(document);
            PDPage page = document.getPage(placement.pageNumber());
            int rotation = Math.floorMod(page.getRotation(), 360);
            if (rotation % 90 != 0) {
                throw new IllegalArgumentException("This PDF has an unsupported page rotation.");
            }
            PDSignature signature = new PDSignature();
            signature.setFilter(PDSignature.FILTER_ADOBE_PPKLITE);
            signature.setSubFilter(PDSignature.SUBFILTER_ETSI_CADES_DETACHED);
            signature.setName(signerName);
            signature.setReason("Digitally signed using a USB token");
            Calendar signingTime = Calendar.getInstance();
            signature.setSignDate(signingTime);
            options.setPage(placement.pageNumber());
            options.setPreferredSignatureSize(SIGNATURE_SPACE);
            document.addSignature(signature, options);
            PDSignatureField field = document.getSignatureFields().stream()
                    .filter(candidate -> candidate.getSignature() != null
                            && candidate.getSignature().getCOSObject() == signature.getCOSObject())
                    .findFirst().orElseThrow(() -> new IOException("Could not create a PDF signature field."));
            addVisibleAppearance(document, page, field, placement, signerName,
                    signingTime.toInstant().atZone(signingTime.getTimeZone().toZoneId()), rotation);
            ExternalSigningSupport signing = document.saveIncrementalForExternalSigning(output);
            try (InputStream content = signing.getContent()) {
                signing.setSignature(createCms(content, privateKey, certificateChain, tokenProvider, algorithm));
            }
            signedPdf = output.toByteArray();
        }
        verifySignedPdf(signedPdf, signerCertificate);
        return signedPdf;
    }

    public static void validateCertificate(X509Certificate certificate) throws GeneralSecurityException {
        certificate.checkValidity();
        if (certificate.getBasicConstraints() >= 0) {
            throw new GeneralSecurityException("Select an end-user signing certificate, not a CA certificate.");
        }
        boolean[] usage = certificate.getKeyUsage();
        if (usage != null && !(usage.length > 0 && usage[0]) && !(usage.length > 1 && usage[1])) {
            throw new GeneralSecurityException("This certificate is not permitted to create digital signatures.");
        }
        signatureAlgorithm(certificate.getPublicKey().getAlgorithm());
    }

    public static String certificateName(X509Certificate certificate) {
        try {
            for (Rdn rdn : new LdapName(certificate.getSubjectX500Principal().getName()).getRdns()) {
                if ("CN".equalsIgnoreCase(rdn.getType())) {
                    return String.valueOf(rdn.getValue());
                }
            }
        } catch (Exception ignored) {
            // A valid certificate still has a usable complete subject when CN is absent.
        }
        return certificate.getSubjectX500Principal().getName();
    }

    private static String signatureAlgorithm(String keyAlgorithm) throws GeneralSecurityException {
        return switch (keyAlgorithm.toUpperCase(java.util.Locale.ROOT)) {
            case "RSA" -> "SHA256withRSA";
            case "EC", "ECDSA" -> "SHA256withECDSA";
            default -> throw new GeneralSecurityException("Only RSA and EC signing certificates are supported.");
        };
    }

    private static byte[] createCms(InputStream content, PrivateKey key, X509Certificate[] chain,
                                    Provider tokenProvider, String algorithm)
            throws IOException, GeneralSecurityException {
        try {
            ContentSigner contentSigner = new JcaContentSignerBuilder(algorithm).setProvider(tokenProvider).build(key);
            Hashtable<ASN1ObjectIdentifier, Attribute> attributes = new Hashtable<>();
            ESSCertIDv2 certificateId = new ESSCertIDv2(MessageDigest.getInstance("SHA-256").digest(chain[0].getEncoded()));
            attributes.put(PKCSObjectIdentifiers.id_aa_signingCertificateV2,
                    new Attribute(PKCSObjectIdentifiers.id_aa_signingCertificateV2,
                            new DERSet(new SigningCertificateV2(new ESSCertIDv2[]{certificateId}))));
            CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
            generator.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(
                    new JcaDigestCalculatorProviderBuilder().setProvider(SOFTWARE_CRYPTO).build())
                    .setSignedAttributeGenerator(new DefaultSignedAttributeTableGenerator(new AttributeTable(attributes)))
                    .build(contentSigner, chain[0]));
            generator.addCertificates(new JcaCertStore(Arrays.asList(chain)));
            CMSTypedData pdfContent = new CMSTypedData() {
                @Override
                public ASN1ObjectIdentifier getContentType() {
                    return CMSObjectIdentifiers.data;
                }

                @Override
                public Object getContent() {
                    return content;
                }

                @Override
                public void write(OutputStream destination) throws IOException {
                    content.transferTo(destination);
                }
            };
            return generator.generate(pdfContent, false).getEncoded("DER");
        } catch (OperatorCreationException | CMSException exception) {
            throw new GeneralSecurityException("The token could not create the PDF signature.", exception);
        }
    }

    /** Checks integrity with the selected certificate; it does not establish CA trust or revocation status. */
    private static void verifySignedPdf(byte[] signedPdf, X509Certificate certificate)
            throws IOException, GeneralSecurityException {
        try (PDDocument document = Loader.loadPDF(signedPdf)) {
            PDSignature signature = document.getLastSignatureDictionary();
            if (signature == null) {
                throw new GeneralSecurityException("The signed PDF is missing its signature.");
            }
            int[] range = signature.getByteRange();
            if (range == null || range.length != 4 || range[0] != 0
                    || (long) range[2] + range[3] != signedPdf.length) {
                throw new GeneralSecurityException("The signature does not cover the completed PDF.");
            }
            CMSSignedData cms = new CMSSignedData(new CMSProcessableByteArray(signature.getSignedContent(signedPdf)),
                    signature.getContents(signedPdf));
            if (cms.getSignerInfos().size() != 1) {
                throw new GeneralSecurityException("The PDF signature has an unexpected signer count.");
            }
            SignerInformation signer = cms.getSignerInfos().getSigners().iterator().next();
            if (!signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider(SOFTWARE_CRYPTO).build(certificate))) {
                throw new GeneralSecurityException("The completed PDF signature failed verification.");
            }
        } catch (CMSException | OperatorCreationException exception) {
            throw new GeneralSecurityException("The completed PDF signature failed verification.", exception);
        }
    }

    private static void rejectCertificationRestrictions(PDDocument document) throws IOException {
        COSDictionary permissions = document.getDocumentCatalog().getCOSObject().getCOSDictionary(COSName.PERMS);
        if (permissions != null && permissions.containsKey(COSName.DOCMDP)) {
            throw new IllegalArgumentException("Certified PDFs with document modification restrictions are not supported.");
        }
        for (PDSignature existing : document.getSignatureDictionaries()) {
            COSArray references = existing.getCOSObject().getCOSArray(COSName.REFERENCE);
            if (references != null) {
                for (int index = 0; index < references.size(); index++) {
                    if (references.getObject(index) instanceof COSDictionary reference
                            && COSName.getPDFName("FieldMDP").equals(reference.getCOSName(COSName.TRANSFORM_METHOD))) {
                        throw new IllegalArgumentException("This PDF has locked signature fields and cannot be signed here.");
                    }
                }
            }
        }
    }

    private static void addVisibleAppearance(PDDocument document, PDPage page, PDSignatureField field,
                                              PdfSignaturePlacement placement, String signerName,
                                              ZonedDateTime signingTime, int rotation) throws IOException {
        PDRectangle crop = page.getCropBox();
        float pageWidth = crop.getWidth();
        float pageHeight = crop.getHeight();
        if (!(pageWidth > 0) || !(pageHeight > 0)) {
            throw new IllegalArgumentException("This PDF has invalid page dimensions.");
        }
        float displayWidth = rotation == 90 || rotation == 270 ? pageHeight : pageWidth;
        float displayHeight = rotation == 90 || rotation == 270 ? pageWidth : pageHeight;
        float x = (float) (placement.percentX() * displayWidth);
        float y = (float) (placement.percentY() * displayHeight);
        float width = (float) (placement.percentWidth() * displayWidth);
        float height = (float) (placement.percentHeight() * displayHeight);
        PDRectangle rectangle = switch (rotation) {
            case 90 -> new PDRectangle(crop.getLowerLeftX() + y, crop.getLowerLeftY() + x, height, width);
            case 180 -> new PDRectangle(crop.getLowerLeftX() + pageWidth - x - width,
                    crop.getLowerLeftY() + y, width, height);
            case 270 -> new PDRectangle(crop.getLowerLeftX() + pageWidth - y - height,
                    crop.getLowerLeftY() + pageHeight - x - width, height, width);
            default -> new PDRectangle(crop.getLowerLeftX() + x,
                    crop.getLowerLeftY() + pageHeight - y - height, width, height);
        };
        PDAnnotationWidget widget = field.getWidgets().get(0);
        widget.setRectangle(rectangle);
        widget.setPage(page);
        widget.setPrinted(true);
        PDAppearanceStream stream = new PDAppearanceStream(document);
        stream.setResources(new PDResources());
        stream.setBBox(new PDRectangle(width, height));
        stream.setMatrix(switch (rotation) {
            case 90 -> new AffineTransform(0, 1, -1, 0, height, 0);
            case 180 -> new AffineTransform(-1, 0, 0, -1, width, height);
            case 270 -> new AffineTransform(0, -1, 1, 0, 0, width);
            default -> new AffineTransform();
        });
        PDFont font = new PDType1Font(Standard14Fonts.FontName.HELVETICA);
        float padding = Math.min(4, Math.min(width, height) / 10);
        float fontSize = Math.max(1, Math.min(10, (height - 2 * padding) / 4));
        try (PDPageContentStream content = new PDPageContentStream(document, stream)) {
            content.setNonStrokingColor(1f);
            content.addRect(0, 0, width, height);
            content.fill();
            content.addRect(0, 0, width, height);
            content.clip();
            content.setStrokingColor(0.25f);
            content.setLineWidth(0.5f);
            content.addRect(0.25f, 0.25f, Math.max(0, width - 0.5f), Math.max(0, height - 0.5f));
            content.stroke();
            content.setNonStrokingColor(0.1f);
            content.beginText();
            content.setFont(font, fontSize);
            content.setLeading(fontSize * 1.25f);
            content.newLineAtOffset(padding, height - padding - fontSize);
            List<String> lines = List.of("Digitally signed by", signerName,
                    signingTime.format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm XXX")));
            for (String line : lines) {
                content.showText(fitText(font, line, fontSize, Math.max(0, width - 2 * padding)));
                content.newLine();
            }
            content.endText();
        }
        PDAppearanceDictionary appearance = new PDAppearanceDictionary();
        appearance.setNormalAppearance(stream);
        widget.setAppearance(appearance);
        widget.getCOSObject().setNeedToBeUpdated(true);
        page.getCOSObject().setNeedToBeUpdated(true);
    }

    private static String fitText(PDFont font, String value, float fontSize, float availableWidth) throws IOException {
        StringBuilder supported = new StringBuilder();
        value.codePoints().forEach(codePoint -> {
            String character = new String(Character.toChars(codePoint));
            try {
                font.encode(character);
                supported.append(character);
            } catch (IOException | IllegalArgumentException exception) {
                supported.append('?');
            }
        });
        String text = supported.toString();
        if (font.getStringWidth(text) / 1000 * fontSize <= availableWidth) {
            return text;
        }
        while (!text.isEmpty() && font.getStringWidth(text + "...") / 1000 * fontSize > availableWidth) {
            text = text.substring(0, text.length() - 1);
        }
        return font.getStringWidth("...") / 1000 * fontSize <= availableWidth ? text + "..." : "";
    }
}
