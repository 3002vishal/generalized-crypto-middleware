package in.cdac.pkcs11_library.service;

import in.cdac.pkcs11_library.dto.TokenSigningDtos.*;
import in.cdac.pkcs11_library.model.PdfSignaturePlacement;
import in.cdac.pkcs11_library.model.SignatureAppearance;
import in.cdac.pkcs11_library.model.TokenInfo;
import in.cdac.pkcs11_library.model.TokenSigningSession;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.util.*;

/** Serializes access to the local token and binds each job to its origin and certificate. */
@Service
public class TokenPdfSigningService {
    private static final Logger log = LoggerFactory.getLogger(TokenPdfSigningService.class);
    private final VendorScannerService scanner;
    private final TokenSessionFactory sessionFactory;
    private final PdfSigningService pdfSigner;
    private final SessionService legacySessions;
    private final Clock clock;
    private final long sessionTtlSeconds;
    private final long maxPdfBytes;
    private final Map<String, DiscoveredToken> discovered = new HashMap<>();
    private ActiveSession active;

    @Autowired
    public TokenPdfSigningService(VendorScannerService scanner, TokenSessionFactory sessionFactory,
                                  PdfSigningService pdfSigner, SessionService legacySessions,
                                  @Value("${bridge.session-ttl-seconds:180}") long sessionTtlSeconds,
                                  @Value("${bridge.max-pdf-bytes:20971520}") long maxPdfBytes) {
        this(scanner, sessionFactory, pdfSigner, legacySessions, Clock.systemUTC(), sessionTtlSeconds, maxPdfBytes);
    }

    TokenPdfSigningService(VendorScannerService scanner, TokenSessionFactory sessionFactory,
                           PdfSigningService pdfSigner, SessionService legacySessions,
                           Clock clock, long sessionTtlSeconds, long maxPdfBytes) {
        if (sessionTtlSeconds < 1 || maxPdfBytes < 1) throw new IllegalArgumentException("Invalid bridge limits.");
        this.scanner = scanner;
        this.sessionFactory = sessionFactory;
        this.pdfSigner = pdfSigner;
        this.legacySessions = legacySessions;
        this.clock = clock;
        this.sessionTtlSeconds = sessionTtlSeconds;
        this.maxPdfBytes = maxPdfBytes;
    }

    public synchronized TokensResponse tokens(String origin) {
        expireSessions();
        requireAvailable();
        discovered.entrySet().removeIf(entry -> !entry.getValue().expiresAt().isAfter(clock.instant()));
        if (discovered.size() > 256) discovered.clear();
        List<ConnectedToken> result = new ArrayList<>();
        for (TokenInfo token : scanner.scan()) {
            String id = UUID.randomUUID().toString();
            discovered.put(id, new DiscoveredToken(token, origin, clock.instant().plusSeconds(120)));
            result.add(new ConnectedToken(id, token.getLabel(), token.getManufacturer(), token.getModel(),
                    token.getSerialNumber(), token.getVendor().getName()));
        }
        return new TokensResponse(List.copyOf(result));
    }

    public synchronized LoginResponse login(String origin, LoginRequest request) {
        char[] pin = request == null ? null : request.pin();
        TokenSigningSession opened = null;
        try {
            expireSessions();
            requireAvailable();
            if (request == null || request.tokenId() == null || pin == null || pin.length == 0 || pin.length > 256) {
                throw failure(HttpStatus.BAD_REQUEST, "Select a token and enter its PIN.");
            }
            DiscoveredToken selected = discovered.get(request.tokenId());
            if (selected == null || !selected.origin().equals(origin) || !selected.expiresAt().isAfter(clock.instant())) {
                throw failure(HttpStatus.BAD_REQUEST, "The token selection expired. Refresh the token list and select it again.");
            }
            opened = sessionFactory.open(selected.token(), pin);
            List<SigningCertificate> certificates = new ArrayList<>();
            Map<String, byte[]> fingerprints = new HashMap<>();
            KeyStore keyStore = opened.getKeyStore();
            Enumeration<String> aliases = keyStore.aliases();
            while (aliases.hasMoreElements()) {
                String alias = aliases.nextElement();
                if (!keyStore.isKeyEntry(alias) || !(keyStore.getCertificate(alias) instanceof X509Certificate certificate)) continue;
                SigningCertificate info = describe(alias, certificate);
                certificates.add(info);
                if (info.valid()) fingerprints.put(alias, fingerprint(certificate));
            }
            if (certificates.isEmpty()) throw failure(HttpStatus.UNPROCESSABLE_ENTITY,
                    "This token has no signing certificates with a corresponding private key.");
            String id = UUID.randomUUID().toString();
            active = new ActiveSession(id, origin, clock.instant().plusSeconds(sessionTtlSeconds), opened, fingerprints);
            opened = null;
            return new LoginResponse(id, List.copyOf(certificates));
        } catch (TokenSigningException ex) {
            throw ex;
        } catch (GeneralSecurityException | IOException | RuntimeException ex) {
            log.warn("Token login failed ({}).", ex.getClass().getSimpleName());
            throw failure(HttpStatus.BAD_REQUEST, loginError(ex));
        } finally {
            if (pin != null) Arrays.fill(pin, '\0');
            if (opened != null) opened.close();
        }
    }

    public synchronized byte[] sign(String origin, String sessionId, String alias, byte[] pdf,
                                    PdfSignaturePlacement placement) {
        return sign(origin, sessionId, alias, pdf,
                placement == null ? null : List.of(placement), SignatureAppearance.defaultAppearance());
    }

    public synchronized byte[] sign(String origin, String sessionId, String alias, byte[] pdf,
                                    List<PdfSignaturePlacement> placements, SignatureAppearance appearance) {
        ActiveSession job = requireSession(origin, sessionId);
        try {
            if (pdf == null || pdf.length == 0) throw failure(HttpStatus.BAD_REQUEST, "Upload a PDF first.");
            if (pdf.length > maxPdfBytes) throw failure(HttpStatus.PAYLOAD_TOO_LARGE, "The PDF exceeds the bridge upload limit.");
            if (placements == null || placements.isEmpty() || placements.size() > 100
                    || placements.stream().anyMatch(Objects::isNull)) {
                throw failure(HttpStatus.BAD_REQUEST, "Choose between 1 and 100 signature placements.");
            }
            for (PdfSignaturePlacement placement : placements) placement.validate();
            if (appearance == null) throw failure(HttpStatus.BAD_REQUEST, "Choose a signature appearance.");
            if (alias == null || !job.certificates().containsKey(alias)) {
                throw failure(HttpStatus.BAD_REQUEST, "Select an eligible signing certificate from this token session.");
            }
            KeyStore keyStore = job.session().getKeyStore();
            if (!(keyStore.getCertificate(alias) instanceof X509Certificate leaf)
                    || !MessageDigest.isEqual(job.certificates().get(alias), fingerprint(leaf))) {
                throw failure(HttpStatus.CONFLICT, "The token certificate changed. Connect the original token and start again.");
            }
            SigningCertificate current = describe(alias, leaf);
            if (!current.valid()) throw failure(HttpStatus.UNPROCESSABLE_ENTITY, current.reason());
            if (!(keyStore.getKey(alias, null) instanceof PrivateKey key)) {
                throw failure(HttpStatus.BAD_REQUEST, "The selected certificate's private key is unavailable.");
            }
            Certificate[] chain = keyStore.getCertificateChain(alias);
            if (chain == null || chain.length == 0) chain = new Certificate[] { leaf };
            X509Certificate[] x509Chain = new X509Certificate[chain.length];
            for (int i = 0; i < chain.length; i++) {
                if (!(chain[i] instanceof X509Certificate x509)) throw new GeneralSecurityException("Invalid certificate chain.");
                x509Chain[i] = x509;
            }
            return pdfSigner.sign(pdf, key, x509Chain, job.session().getProvider(), List.copyOf(placements), appearance);
        } catch (TokenSigningException ex) {
            throw ex;
        } catch (IllegalArgumentException ex) {
            throw failure(HttpStatus.BAD_REQUEST, ex.getMessage());
        } catch (IOException ex) {
            log.warn("PDF signing failed ({}).", ex.getClass().getSimpleName());
            throw failure(HttpStatus.BAD_REQUEST, "The PDF could not be signed. Check that it is readable, unencrypted, and permits an added signature.");
        } catch (GeneralSecurityException | RuntimeException ex) {
            log.warn("Token signing failed ({}).", ex.getClass().getSimpleName());
            throw failure(HttpStatus.UNPROCESSABLE_ENTITY, "Signing failed. Check that the selected token is connected, then unlock it and try again.");
        } finally {
            closeActive();
        }
    }

    public synchronized void logout(String origin, String sessionId) {
        expireSessions();
        if (active == null) return;
        requireSession(origin, sessionId);
        closeActive();
    }

    @Scheduled(fixedDelay = 15000)
    public synchronized void expireSessions() {
        if (active != null && !active.expiresAt().isAfter(clock.instant())) closeActive();
        discovered.entrySet().removeIf(entry -> !entry.getValue().expiresAt().isAfter(clock.instant()));
    }

    @PreDestroy
    public synchronized void shutdown() { closeActive(); }

    public synchronized boolean hasActiveSession() {
        expireSessions();
        return active != null;
    }

    private ActiveSession requireSession(String origin, String id) {
        expireSessions();
        if (active == null || id == null || !active.origin().equals(origin) || !active.id().equals(id)) {
            throw failure(HttpStatus.UNAUTHORIZED, "The signing session expired or is unavailable. Unlock your token again.");
        }
        if (legacySessions.isLoggedIn()) throw failure(HttpStatus.CONFLICT, "Close the existing token enrollment session before signing a PDF.");
        return active;
    }

    private void requireAvailable() {
        if (active != null) throw failure(HttpStatus.CONFLICT, "A token signing session is already open. Finish or cancel that operation first.");
        if (legacySessions.isLoggedIn()) throw failure(HttpStatus.CONFLICT, "Log out of the existing token enrollment session before signing a PDF.");
    }

    private void closeActive() {
        if (active != null) {
            active.session().close();
            active = null;
        }
    }

    private SigningCertificate describe(String alias, X509Certificate cert) {
        String reason = "";
        Instant now = clock.instant();
        String algorithm = cert.getPublicKey().getAlgorithm();
        if (now.isBefore(cert.getNotBefore().toInstant())) reason = "This certificate is not yet valid.";
        else if (!now.isBefore(cert.getNotAfter().toInstant())) reason = "This certificate has expired.";
        else if (cert.getBasicConstraints() >= 0) reason = "Select an end-user signing certificate, not a CA certificate.";
        else if (!"RSA".equalsIgnoreCase(algorithm) && !"EC".equalsIgnoreCase(algorithm)) reason = "This certificate's key algorithm is not supported for PDF signing.";
        boolean[] usage = cert.getKeyUsage();
        if (reason.isEmpty() && usage != null && !(usage.length > 0 && usage[0]) && !(usage.length > 1 && usage[1])) {
            reason = "This certificate is not permitted to create digital signatures.";
        }
        return new SigningCertificate(alias, commonName(cert), cert.getSubjectX500Principal().getName(),
                cert.getIssuerX500Principal().getName(), cert.getSerialNumber().toString(16),
                cert.getNotBefore().toInstant(), cert.getNotAfter().toInstant(), algorithm, reason.isEmpty(), reason);
    }

    private static String commonName(X509Certificate cert) {
        String subject = cert.getSubjectX500Principal().getName();
        try {
            for (Rdn rdn : new LdapName(subject).getRdns()) {
                if ("CN".equalsIgnoreCase(rdn.getType())) return String.valueOf(rdn.getValue());
            }
        } catch (Exception ignored) { }
        return subject;
    }

    private static byte[] fingerprint(X509Certificate cert) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
    }

    private static String loginError(Throwable error) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            String message = cause.getMessage();
            if (message == null) continue;
            if (message.contains("CKR_PIN_LOCKED")) return "The token PIN is locked. Use your token vendor's recovery procedure.";
            if (message.contains("CKR_PIN_INCORRECT")) return "The token PIN is incorrect. Check it before trying again; repeated failures can lock the token.";
            if (message.contains("CKR_TOKEN_NOT_PRESENT") || message.contains("CKR_DEVICE_REMOVED")) return "The token was removed. Reconnect it and refresh the token list.";
        }
        return "Could not unlock the token. Check its PIN, connection, and installed vendor driver. Repeated incorrect PIN attempts can lock the token.";
    }

    private static TokenSigningException failure(HttpStatus status, String message) {
        return new TokenSigningException(status, message);
    }

    private record DiscoveredToken(TokenInfo token, String origin, Instant expiresAt) { }
    private record ActiveSession(String id, String origin, Instant expiresAt, TokenSigningSession session,
                                 Map<String, byte[]> certificates) { }
}
