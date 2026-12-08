package in.cdac.pkcs11_library.desktop;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

class BridgeInstanceLockTest {
    @TempDir Path directory;

    @Test
    void secondLauncherCannotTakeLockAndAClosedOwnerDoesNotLeaveAStaleLock() throws Exception {
        BridgeInstanceLock first = BridgeInstanceLock.acquire(directory).orElseThrow();
        try {
            assertThat(BridgeInstanceLock.acquire(directory)).isEmpty();
        } finally { first.close(); }
        try (BridgeInstanceLock replacement = BridgeInstanceLock.acquire(directory).orElseThrow()) {
            assertThat(replacement).isNotNull();
        }
    }
}
