package in.cdac.pkcs11_library.service;

import in.cdac.pkcs11_library.dto.CertInfo;
import in.cdac.pkcs11_library.model.SessionInfo;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.springframework.stereotype.Service;

import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Date;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Lists the certificates on the logged-in token that can be used to sign mail.
 * Only entries that have a private key and a certificate are returned.
 * CA certificates and certificates that cannot sign are left out.
 */
@Service
public class CertService {

    private final SessionService sessionService;

    public CertService(SessionService sessionService) {
        this.sessionService = sessionService;
    }

    public List<CertInfo> listCertificates(String from) throws Exception {

        SessionInfo session = sessionService.getSession();

        if (session == null || session.getKeyStore() == null) {
            throw new IllegalStateException(
                    "No active PKCS#11 session. Please login first.");
        }

        KeyStore keyStore = session.getKeyStore();
        String sender = from == null ? "" : from.trim().toLowerCase(Locale.ROOT);
        Date now = new Date();

        List<CertInfo> result = new ArrayList<>();

        Enumeration<String> aliases = keyStore.aliases();

        while (aliases.hasMoreElements()) {

            String alias = aliases.nextElement();

            // Only entries that hold a private key can sign.
            if (!keyStore.isKeyEntry(alias)) {
                continue;
            }

            Certificate raw = keyStore.getCertificate(alias);

            if (!(raw instanceof X509Certificate cert)) {
                continue;
            }

            // Skip CA certificates and certificates not allowed to sign.
            if (cert.getBasicConstraints() != -1 || !canSign(cert)) {
                continue;
            }

            X500Name subject =
                    X500Name.getInstance(cert.getSubjectX500Principal().getEncoded());
            X500Name issuer =
                    X500Name.getInstance(cert.getIssuerX500Principal().getEncoded());

            Set<String> emails = emailsOf(cert, subject);

            String name = commonName(subject);
            String issuerName = commonName(issuer);

            result.add(new CertInfo(
                    alias,
                    name != null ? name : alias,
                    issuerName != null ? issuerName : issuer.toString(),
                    emails.isEmpty() ? "" : emails.iterator().next(),
                    new ArrayList<>(emails),
                    cert.getNotBefore().toInstant().toString(),
                    cert.getNotAfter().toInstant().toString(),
                    now.after(cert.getNotAfter()),
                    now.before(cert.getNotBefore()),
                    !sender.isEmpty() && emails.contains(sender),
                    cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal()),
                    cert.getSerialNumber().toString(16)
            ));
        }

        return result;
    }

    private static boolean canSign(X509Certificate cert) {
        boolean[] usage = cert.getKeyUsage();
        if (usage == null) {
            return true;            // no restriction stated
        }
        boolean digitalSignature = usage.length > 0 && usage[0];
        boolean nonRepudiation = usage.length > 1 && usage[1];
        return digitalSignature || nonRepudiation;
    }

    private static String commonName(X500Name name) {
        RDN[] rdns = name.getRDNs(BCStyle.CN);
        if (rdns.length == 0) {
            return null;
        }
        return IETFUtils.valueToString(rdns[0].getFirst().getValue());
    }

    private static Set<String> emailsOf(X509Certificate cert, X500Name subject)
            throws Exception {

        Set<String> emails = new LinkedHashSet<>();

        // Email addresses in the Subject Alternative Name (type 1 = rfc822Name).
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

        // Email address in the certificate subject.
        for (RDN rdn : subject.getRDNs(BCStyle.EmailAddress)) {
            emails.add(IETFUtils.valueToString(rdn.getFirst().getValue())
                    .trim().toLowerCase(Locale.ROOT));
        }

        return emails;
    }
}