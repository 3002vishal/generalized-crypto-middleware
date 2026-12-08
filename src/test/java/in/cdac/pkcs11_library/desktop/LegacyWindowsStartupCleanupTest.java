package in.cdac.pkcs11_library.desktop;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.*;

class LegacyWindowsStartupCleanupTest {
    @TempDir Path directory;

    @Test
    void removesOnlyItsExactLegacyRunValueAndNeverAddsStartup() throws Exception {
        Path launcher = directory.resolve("CDAC Token Bridge.exe");
        List<List<String>> calls = new ArrayList<>();
        LegacyWindowsStartupCleanup cleanup = cleanup(launcher,
                "CDACTokenBridge    REG_SZ    \"" + launcher + "\" --desktop --minimized\r\n", calls, 0);
        assertThat(cleanup.removeIfOwned()).isTrue();
        assertThat(calls).hasSize(2);
        assertThat(calls.get(1)).containsExactly("reg.exe", "delete", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "/v", "CDACTokenBridge", "/f");
        assertThat(calls).allSatisfy(command -> assertThat(command).doesNotContain("add", "cmd.exe", "powershell.exe"));
    }

    @Test
    void removesOldInstallPathWithKnownBridgeExecutableName() throws Exception {
        List<List<String>> calls = new ArrayList<>();
        LegacyWindowsStartupCleanup cleanup = cleanup(directory.resolve("new/CDAC Token Bridge.exe"),
                "CDACTokenBridge REG_SZ \"C:\\Previous Install\\CDAC Token Bridge.exe\" --desktop\n", calls, 0);
        assertThat(cleanup.removeIfOwned()).isTrue();
    }

    @Test
    void removesDisabledInstallerMarkerWithoutTouchingSharedRunKey() throws Exception {
        List<List<String>> calls = new ArrayList<>();
        LegacyWindowsStartupCleanup cleanup = cleanup(directory.resolve("CDAC Token Bridge.exe"),
                "CDACTokenBridge    REG_SZ    \r\n", calls, 0);
        assertThat(cleanup.removeIfOwned()).isTrue();
        assertThat(calls.get(1)).contains("/v", "CDACTokenBridge");
    }

    @Test
    void leavesUnrelatedOrUnexpectedCommandsUntouched() throws Exception {
        for (String command : List.of("\"C:\\Other\\another.exe\" --desktop",
                "\"C:\\Other\\CDAC Token Bridge.exe\" --desktop & calc.exe",
                "powershell.exe -Command anything", "\"C:\\Other\\CDAC Token Bridge.exe\" --unrelated")) {
            List<List<String>> calls = new ArrayList<>();
            LegacyWindowsStartupCleanup cleanup = cleanup(directory.resolve("CDAC Token Bridge.exe"),
                    "CDACTokenBridge REG_SZ " + command + "\r\n", calls, 0);
            assertThat(cleanup.removeIfOwned()).isFalse();
            assertThat(calls).hasSize(1);
        }
    }

    @Test
    void developmentAndNonWindowsRunsNeverQueryOrChangeRegistry() throws Exception {
        LegacyWindowsStartupCleanup.CommandRunner failIfCalled = command -> { throw new AssertionError("Registry access is forbidden in this test."); };
        assertThat(new LegacyWindowsStartupCleanup(true, null, failIfCalled).removeIfOwned()).isFalse();
        assertThat(new LegacyWindowsStartupCleanup(false, directory.resolve("Bridge.exe"), failIfCalled).removeIfOwned()).isFalse();
    }

    @Test
    void missingValueIsHarmlessAndDeletionFailureIsNotReportedAsSuccess() throws Exception {
        List<List<String>> calls = new ArrayList<>();
        LegacyWindowsStartupCleanup missing = new LegacyWindowsStartupCleanup(true, directory.resolve("Bridge.exe"), command -> {
            calls.add(command);
            return new LegacyWindowsStartupCleanup.CommandResult(1, "Value not found");
        });
        assertThat(missing.removeIfOwned()).isFalse();
        assertThat(calls).hasSize(1);
        LegacyWindowsStartupCleanup denied = cleanup(directory.resolve("CDAC Token Bridge.exe"),
                "CDACTokenBridge REG_SZ \"" + directory.resolve("CDAC Token Bridge.exe") + "\" --desktop", new ArrayList<>(), 1);
        assertThatThrownBy(denied::removeIfOwned).isInstanceOf(IOException.class);
    }

    private LegacyWindowsStartupCleanup cleanup(Path launcher, String query, List<List<String>> calls, int deleteExit) {
        return new LegacyWindowsStartupCleanup(true, launcher, command -> {
            calls.add(command);
            return new LegacyWindowsStartupCleanup.CommandResult(command.get(1).equals("query") ? 0 : deleteExit, query);
        });
    }
}
