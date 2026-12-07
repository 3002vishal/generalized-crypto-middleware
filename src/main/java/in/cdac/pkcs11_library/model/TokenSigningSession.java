package in.cdac.pkcs11_library.model;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.AuthProvider;
import java.security.KeyStore;
import java.security.Provider;

/** A token login owned by one PDF-signing job, independent of legacy enrollment sessions. */
public class TokenSigningSession implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(TokenSigningSession.class);
    private final Provider provider;
    private final KeyStore keyStore;
    private final Path configFile;
    private boolean closed;

    public TokenSigningSession(Provider provider, KeyStore keyStore, Path configFile) {
        this.provider = provider;
        this.keyStore = keyStore;
        this.configFile = configFile;
    }

    public Provider getProvider() { return provider; }
    public KeyStore getKeyStore() { return keyStore; }

    @Override
    public synchronized void close() {
        if (closed) return;
        closed = true;
        try {
            if (provider instanceof AuthProvider authProvider) authProvider.logout();
        } catch (Exception ex) {
            log.warn("Token logout failed ({}).", ex.getClass().getSimpleName());
        } finally {
            if (configFile != null) {
                try {
                    Files.deleteIfExists(configFile);
                } catch (Exception ex) {
                    log.warn("Unable to remove temporary token configuration.");
                }
            }
        }
    }
}
