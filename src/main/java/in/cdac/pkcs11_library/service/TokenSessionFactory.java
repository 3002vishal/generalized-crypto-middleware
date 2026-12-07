package in.cdac.pkcs11_library.service;

import in.cdac.pkcs11_library.model.TokenInfo;
import in.cdac.pkcs11_library.model.TokenSigningSession;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.Provider;
import java.security.Security;
import java.util.UUID;

@Component
public class TokenSessionFactory {
    public TokenSigningSession open(TokenInfo token, char[] pin)
            throws GeneralSecurityException, IOException {
        Provider base = Security.getProvider("SunPKCS11");
        if (base == null) throw new GeneralSecurityException("SunPKCS11 is unavailable in this Java runtime.");
        // This path comes exclusively from server-side discovery, never from the HTTP request.
        String library = Path.of(token.getVendor().getDllPath()).toAbsolutePath().toString().replace('\\', '/');
        if (library.contains("\n") || library.contains("\r") || library.contains("\"") || library.contains("\0")) {
            throw new GeneralSecurityException("Invalid configured driver path.");
        }
        Path config = Files.createTempFile("pdf-token-", ".cfg");
        Provider provider = null;
        try {
            Files.writeString(config, "name=PdfToken" + UUID.randomUUID().toString().replace("-", "")
                    + "\nlibrary=\"" + library + "\"\nslot=" + token.getSlotId()
                    + "\ndestroyTokenAfterLogout=true\n");
            provider = base.configure(config.toString());
            // Explicit Provider objects avoid global provider-name collisions across operations.
            KeyStore keyStore = KeyStore.getInstance("PKCS11", provider);
            keyStore.load(null, pin);
            return new TokenSigningSession(provider, keyStore, config);
        } catch (GeneralSecurityException | IOException | RuntimeException ex) {
            new TokenSigningSession(provider, null, config).close();
            throw ex;
        }
    }
}
