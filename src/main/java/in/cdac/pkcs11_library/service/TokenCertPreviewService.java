package in.cdac.pkcs11_library.service;

import com.sun.jna.Memory;
import com.sun.jna.NativeLong;
import com.sun.jna.ptr.NativeLongByReference;
import in.cdac.pkcs11_library.dto.CertInfo;
import in.cdac.pkcs11_library.model.TokenInfo;
import in.cdac.pkcs11_library.pkcs11.CK_ATTRIBUTE;
import in.cdac.pkcs11_library.pkcs11.PublicCertLibrary;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.springframework.stereotype.Service;

import java.io.ByteArrayInputStream;
import java.lang.ref.Reference;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Lists the certificates on a token WITHOUT a PIN, so the plugin can show who will sign
 * before the user types the PIN. Certificates are public objects on the token, so no login
 * is needed to read them. Private keys are never touched, and no login function is even declared.
 *
 * This is only a preview. The list after login (CertService) stays the one that decides
 * which certificate signs, because only that list knows which certificates have a private key.
 *
 * The token must be one the bridge detects right now (same slot and same driver DLL), so a web page
 * cannot make the bridge load an arbitrary library.
 */
@Service
public class TokenCertPreviewService {

    private static final long KNOWN_TOKENS_MS = 20_000L;

    private static final long CKR_OK = 0L;
    private static final long CKR_CRYPTOKI_ALREADY_INITIALIZED = 0x191L;
    private static final long CKF_SERIAL_SESSION = 0x4L;        // read-only session
    private static final long CKA_CLASS = 0x0L;
    private static final long CKA_VALUE = 0x11L;
    private static final long CKO_CERTIFICATE = 0x1L;
    private static final int MAX_OBJECTS = 64;
    private static final int MAX_CERT_BYTES = 65_536;

    private final VendorScannerService scanner;

    private List<TokenInfo> knownTokens = new ArrayList<>();
    private long knownAt;

    public TokenCertPreviewService(VendorScannerService scanner) {
        this.scanner = scanner;
    }

    public synchronized List<CertInfo> preview(long slotId, String dllPath, String from) throws Exception {

        if (dllPath == null || dllPath.isBlank()) {
            throw new IllegalArgumentException("The token driver is missing.");
        }
        if (!isDetected(slotId, dllPath)) {
            throw new IllegalArgumentException("This token was not found. Reinsert it and try again.");
        }

        List<X509Certificate> certs = readCertificates(slotId, dllPath);

        String sender = from == null ? "" : from.trim().toLowerCase(Locale.ROOT);
        Date now = new Date();
        List<CertInfo> result = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();

        for (X509Certificate cert : certs) {

            // Skip CA certificates and certificates not allowed to sign (same rule as CertService).
            if (cert.getBasicConstraints() != -1 || !canSign(cert)) {
                continue;
            }
            String serial = cert.getSerialNumber().toString(16);
            if (!seen.add(serial + "|" + cert.getIssuerX500Principal().getName())) {
                continue;                   // the same certificate listed twice
            }

            X500Name subject = X500Name.getInstance(cert.getSubjectX500Principal().getEncoded());
            X500Name issuer = X500Name.getInstance(cert.getIssuerX500Principal().getEncoded());
            Set<String> emails = emailsOf(cert, subject);
            String name = commonName(subject);
            String issuerName = commonName(issuer);

            result.add(new CertInfo(
                    serial,
                    name != null ? name : serial,
                    issuerName != null ? issuerName : issuer.toString(),
                    emails.isEmpty() ? "" : emails.iterator().next(),
                    new ArrayList<>(emails),
                    cert.getNotBefore().toInstant().toString(),
                    cert.getNotAfter().toInstant().toString(),
                    now.after(cert.getNotAfter()),
                    now.before(cert.getNotBefore()),
                    !sender.isEmpty() && emails.contains(sender),
                    cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal()),
                    serial
            ));
        }
        return result;
    }

    /** Reads the DER certificates of the slot through a read-only session, without any login. */
    private List<X509Certificate> readCertificates(long slotId, String dllPath) throws Exception {

        PublicCertLibrary lib = PublicCertLibrary.load(dllPath);

        NativeLong rv = lib.C_Initialize(null);
        boolean ownsInit = rv.longValue() == CKR_OK;
        if (!ownsInit && rv.longValue() != CKR_CRYPTOKI_ALREADY_INITIALIZED) {
            throw new IllegalStateException("PKCS#11 initialization failed: 0x%X".formatted(rv.longValue()));
        }

        NativeLongByReference session = new NativeLongByReference();
        boolean sessionOpen = false;

        try {
            // Some drivers (SafeSign) want the slot list read before a slot is used.
            NativeLongByReference count = new NativeLongByReference();
            lib.C_GetSlotList((byte) 1, null, count);
            int slots = (int) Math.min(unsigned(count.getValue()), 256);
            if (slots > 0) {
                lib.C_GetSlotList((byte) 1, new NativeLong[slots], count);
            }

            rv = lib.C_OpenSession(new NativeLong(slotId), new NativeLong(CKF_SERIAL_SESSION),
                    null, null, session);
            if (rv.longValue() != CKR_OK) {
                throw new IllegalStateException("Could not open a session: 0x%X".formatted(rv.longValue()));
            }
            sessionOpen = true;
            NativeLong hSession = session.getValue();

            // Find the certificate objects: CKA_CLASS = CKO_CERTIFICATE.
            Memory classValue = new Memory(NativeLong.SIZE);
            classValue.setNativeLong(0, new NativeLong(CKO_CERTIFICATE));

            CK_ATTRIBUTE[] search = (CK_ATTRIBUTE[]) new CK_ATTRIBUTE().toArray(1);
            search[0].type = new NativeLong(CKA_CLASS);
            search[0].pValue = classValue;
            search[0].ulValueLen = new NativeLong(NativeLong.SIZE);

            rv = lib.C_FindObjectsInit(hSession, search, new NativeLong(1));
            Reference.reachabilityFence(classValue);
            if (rv.longValue() != CKR_OK) {
                throw new IllegalStateException("Certificate search failed: 0x%X".formatted(rv.longValue()));
            }

            NativeLong[] handles = new NativeLong[MAX_OBJECTS];
            NativeLongByReference found = new NativeLongByReference();
            int total;
            try {
                rv = lib.C_FindObjects(hSession, handles, new NativeLong(MAX_OBJECTS), found);
                if (rv.longValue() != CKR_OK) {
                    throw new IllegalStateException("Certificate search failed: 0x%X".formatted(rv.longValue()));
                }
                total = (int) Math.min(unsigned(found.getValue()), MAX_OBJECTS);
            } finally {
                lib.C_FindObjectsFinal(hSession);
            }

            List<X509Certificate> certs = new ArrayList<>();
            CertificateFactory factory = CertificateFactory.getInstance("X.509");

            for (int i = 0; i < total; i++) {
                byte[] der = readValue(lib, hSession, handles[i]);
                if (der == null) {
                    continue;
                }
                try {
                    certs.add((X509Certificate) factory.generateCertificate(new ByteArrayInputStream(der)));
                } catch (Exception skipped) {
                    // not an X.509 certificate we can read: ignore it
                }
            }
            return certs;

        } finally {
            if (sessionOpen) {
                lib.C_CloseSession(session.getValue());
            }
            if (ownsInit) {
                lib.C_Finalize(null);
            }
        }
    }

    /** CKA_VALUE (the DER bytes) of one object, or null when it cannot be read. */
    private static byte[] readValue(PublicCertLibrary lib, NativeLong hSession, NativeLong object) {

        CK_ATTRIBUTE[] attr = (CK_ATTRIBUTE[]) new CK_ATTRIBUTE().toArray(1);
        attr[0].type = new NativeLong(CKA_VALUE);
        attr[0].pValue = null;
        attr[0].ulValueLen = new NativeLong(0);

        NativeLong rv = lib.C_GetAttributeValue(hSession, object, attr, new NativeLong(1));   // asks for the size
        long length = unsigned(attr[0].ulValueLen);
        if (rv.longValue() != CKR_OK || length <= 0 || length > MAX_CERT_BYTES) {
            return null;
        }

        Memory buffer = new Memory(length);
        attr[0].pValue = buffer;
        attr[0].ulValueLen = new NativeLong(length);

        rv = lib.C_GetAttributeValue(hSession, object, attr, new NativeLong(1));
        if (rv.longValue() != CKR_OK) {
            return null;
        }
        int actual = (int) Math.min(unsigned(attr[0].ulValueLen), length);
        byte[] der = buffer.getByteArray(0, actual);
        Reference.reachabilityFence(buffer);
        return der;
    }

    private static long unsigned(NativeLong value) {
        return NativeLong.SIZE == 4 ? Integer.toUnsignedLong(value.intValue()) : value.longValue();
    }

    /** True when the bridge sees this slot with this driver right now (list kept for a few seconds). */
    private boolean isDetected(long slotId, String dllPath) {

        long now = System.currentTimeMillis();
        if (now - knownAt > KNOWN_TOKENS_MS) {
            List<TokenInfo> found = scanner.scan();
            knownTokens = found == null ? new ArrayList<>() : new ArrayList<>(found);
            knownAt = now;
        }
        for (TokenInfo t : knownTokens) {
            if (t.getSlotId() == slotId && t.getVendor() != null
                    && dllPath.equalsIgnoreCase(t.getVendor().getDllPath())) {
                return true;
            }
        }
        return false;
    }

    private static boolean canSign(X509Certificate cert) {
        boolean[] usage = cert.getKeyUsage();
        if (usage == null) {
            return true;
        }
        return (usage.length > 0 && usage[0]) || (usage.length > 1 && usage[1]);
    }

    private static String commonName(X500Name name) {
        RDN[] rdns = name.getRDNs(BCStyle.CN);
        return rdns.length == 0 ? null : IETFUtils.valueToString(rdns[0].getFirst().getValue());
    }

    private static Set<String> emailsOf(X509Certificate cert, X500Name subject) throws Exception {

        Set<String> emails = new LinkedHashSet<>();

        Collection<List<?>> sans = cert.getSubjectAlternativeNames();
        if (sans != null) {
            for (List<?> san : sans) {
                if (san.size() >= 2
                        && san.get(0) instanceof Integer type && type == 1
                        && san.get(1) instanceof String value) {
                    emails.add(value.trim().toLowerCase(Locale.ROOT));
                }
            }
        }
        for (RDN rdn : subject.getRDNs(BCStyle.EmailAddress)) {
            emails.add(IETFUtils.valueToString(rdn.getFirst().getValue()).trim().toLowerCase(Locale.ROOT));
        }
        return emails;
    }
}