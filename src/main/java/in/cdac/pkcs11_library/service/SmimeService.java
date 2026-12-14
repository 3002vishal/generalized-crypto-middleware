package in.cdac.pkcs11_library.service;

import in.cdac.pkcs11_library.dto.CertInfo;
import in.cdac.pkcs11_library.dto.SmimeRequest;
import in.cdac.pkcs11_library.model.SessionInfo;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Signs a mail as S/MIME (detached CMS signature, SHA-256).
 * The token creates the signature; the key never leaves it.
 * The signed mail has the same layout as the one built by the Node.js bridge.
 */
@Service
public class SmimeService {

    private static final Pattern HEADER_CONTROL =
            Pattern.compile("[\\u0000-\\u0008\\u000a-\\u001f\\u007f]");
    private static final Pattern ANGLE_ADDRESS =
            Pattern.compile("<([^<>]+)>\\s*$");

    /** One token operation at a time. */
    private static final Object TOKEN_LOCK = new Object();

    private final SessionService sessionService;
    private final CertService certService;

    public SmimeService(SessionService sessionService, CertService certService) {
        this.sessionService = sessionService;
        this.certService = certService;
    }

    /** Returns the complete signed mail (headers + multipart/signed). */
    public String sign(SmimeRequest request) throws Exception {

        // ---- 1. Check the request ----------------------------------------
        if (request == null) {
            throw new IllegalArgumentException("No request.");
        }
        require(request.alias(), "No certificate selected.");
        require(request.mime(), "No MIME content.");
        require(request.to(), "No recipient.");
        require(request.from(), "No sender.");

        String subject = isBlank(request.subject()) ? "(no subject)" : request.subject();

        // These values go straight into mail headers, so line breaks are refused.
        checkHeaderValue("from", request.from());
        checkHeaderValue("to", request.to());
        checkHeaderValue("cc", request.cc());
        checkHeaderValue("bcc", request.bcc());
        checkHeaderValue("subject", subject);

        // ---- 2. Make line endings CRLF and check the mail ----------------
        String mime = request.mime().replaceAll("\\r?\\n", "\r\n");

        String problem = MimeChecker.problem(mime);
        if (problem != null) {
            throw new IllegalArgumentException(problem);
        }

        // ---- 3. Session and certificate ----------------------------------
        SessionInfo session = sessionService.getSession();
        if (session == null || session.getKeyStore() == null) {
            throw new IllegalStateException(
                    "No active PKCS#11 session. Please login first.");
        }

        CertInfo cert = certService.listCertificates(addressOf(request.from()))
                .stream()
                .filter(c -> c.alias().equals(request.alias()))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException(
                        "The selected certificate was not found on the token "
                                + "or cannot sign mail."));

        if (cert.expired() || cert.notYetValid()) {
            throw new IllegalArgumentException(
                    "The selected certificate is not valid at this time.");
        }
        if (!cert.matches()) {
            throw new IllegalArgumentException(
                    "The selected certificate does not match the sender address.");
        }

        // ---- 4. Sign (the token does the signing) ------------------------
        byte[] signature;
        synchronized (TOKEN_LOCK) {
            signature = createSignature(
                    session.getKeyStore(),
                    request.alias(),
                    mime.getBytes(StandardCharsets.US_ASCII));
        }

        // ---- 5. Build the signed mail ------------------------------------
        return assemble(request, subject, mime, signature);
    }

    // ----------------------------------------------------------------------

    /** Detached CMS signature over exactly these bytes, as DER. */
    private static byte[] createSignature(
            KeyStore keyStore, String alias, byte[] content) throws Exception {

        Key key = keyStore.getKey(alias, null);
        if (!(key instanceof PrivateKey privateKey)) {
            throw new IllegalArgumentException(
                    "The selected entry has no private key.");
        }

        X509Certificate signerCert = (X509Certificate) keyStore.getCertificate(alias);

        // Signer certificate first, then the chain without the root CA.
        List<X509Certificate> certs = new ArrayList<>();
        certs.add(signerCert);
        Certificate[] chain = keyStore.getCertificateChain(alias);
        if (chain != null) {
            for (int i = 1; i < chain.length; i++) {
                if (chain[i] instanceof X509Certificate c
                        && !c.getSubjectX500Principal().equals(c.getIssuerX500Principal())) {
                    certs.add(c);
                }
            }
        }

        String algorithm = switch (privateKey.getAlgorithm()) {
            case "RSA" -> "SHA256withRSA";
            case "EC", "ECDSA" -> "SHA256withECDSA";
            default -> throw new IllegalArgumentException(
                    "Unsupported key type: " + privateKey.getAlgorithm());
        };

        // The signing provider is the token's PKCS#11 provider.
        ContentSigner signer = new JcaContentSignerBuilder(algorithm)
                .setProvider(keyStore.getProvider())
                .build(privateKey);

        CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
        generator.addSignerInfoGenerator(
                new JcaSignerInfoGeneratorBuilder(
                        new JcaDigestCalculatorProviderBuilder().build())
                        .build(signer, signerCert));
        generator.addCertificates(new JcaCertStore(certs));

        // false = detached: the signature does not contain the mail.
        CMSSignedData signed =
                generator.generate(new CMSProcessableByteArray(content), false);

        return signed.getEncoded();
    }

    /** Same layout as the Node.js bridge: outer headers + multipart/signed. */
    private static String assemble(
            SmimeRequest request, String subject, String originalMime, byte[] signature) {

        String boundary = "signed_boundary_" + System.currentTimeMillis();

        String signatureBase64 = Base64
                .getMimeEncoder(76, new byte[]{'\r', '\n'})
                .encodeToString(signature);

        StringBuilder sb = new StringBuilder(originalMime.length() + 4096);
        sb.append("From: ").append(request.from()).append("\r\n");
        sb.append("To: ").append(request.to()).append("\r\n");
        if (!isBlank(request.cc())) {
            sb.append("Cc: ").append(request.cc()).append("\r\n");
        }
        if (!isBlank(request.bcc())) {
            sb.append("Bcc: ").append(request.bcc()).append("\r\n");
        }
        sb.append("Subject: ").append(subject).append("\r\n");
        sb.append("Date: ").append(java.time.format.DateTimeFormatter.RFC_1123_DATE_TIME
                .format(java.time.ZonedDateTime.now(java.time.ZoneOffset.UTC)))
                .append("\r\n");
        sb.append("MIME-Version: 1.0\r\n");
        sb.append("Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; ")
                .append("micalg=sha-256; boundary=\"").append(boundary).append("\"\r\n");
        sb.append("\r\n");
        sb.append("--").append(boundary).append("\r\n");
        sb.append(originalMime);                      // the signed bytes, unchanged
        sb.append("\r\n");
        sb.append("--").append(boundary).append("\r\n");
        sb.append("Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\n");
        sb.append("Content-Transfer-Encoding: base64\r\n");
        sb.append("Content-Disposition: attachment; filename=\"smime.p7s\"\r\n");
        sb.append("\r\n");
        sb.append(signatureBase64).append("\r\n");
        sb.append("--").append(boundary).append("--\r\n");
        return sb.toString();
    }

    // ----------------------------------------------------------------------

    private static String addressOf(String from) {
        String value = from.trim();
        Matcher m = ANGLE_ADDRESS.matcher(value);
        return (m.find() ? m.group(1) : value).trim().toLowerCase(Locale.ROOT);
    }

    private static void require(String value, String message) {
        if (isBlank(value)) {
            throw new IllegalArgumentException(message);
        }
    }

    private static void checkHeaderValue(String name, String value) {
        if (isBlank(value)) {
            return;
        }
        if (value.length() > 8000 || HEADER_CONTROL.matcher(value).find()) {
            throw new IllegalArgumentException("Invalid " + name + " value.");
        }
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}