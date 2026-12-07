package in.cdac.pkcs11_library.model;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.security.auth.login.LoginException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.AuthProvider;
import java.security.KeyStore;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;

class TokenSigningSessionTest {
    @TempDir Path temporary;

    @Test
    void logoutRemovesTemporaryConfigurationAndIsIdempotent() throws Exception {
        AuthProvider provider = mock(AuthProvider.class);
        Path config = Files.writeString(temporary.resolve("token.cfg"), "name=Test");
        TokenSigningSession session = new TokenSigningSession(provider, mock(KeyStore.class), config);
        session.close();
        session.close();
        verify(provider, times(1)).logout();
        assertThat(config).doesNotExist();
    }

    @Test
    void logoutFailureStillRemovesTemporaryConfiguration() throws Exception {
        AuthProvider provider = mock(AuthProvider.class);
        doThrow(new LoginException("Device removed")).when(provider).logout();
        Path config = Files.writeString(temporary.resolve("token.cfg"), "name=Test");
        new TokenSigningSession(provider, null, config).close();
        assertThat(config).doesNotExist();
    }
}
