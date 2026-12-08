package in.cdac.pkcs11_library.desktop;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** One-way upgrade migration. This release can remove its old startup entry but can never enable it. */
public final class LegacyWindowsStartupCleanup {
    private static final String RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    private static final String ENTRY = "CDACTokenBridge";
    private static final Pattern VALUE = Pattern.compile("(?im)^[ \\t]*CDACTokenBridge[ \\t]+REG_(?:SZ|EXPAND_SZ)[ \\t]*(.*)$");
    private static final Pattern COMMAND = Pattern.compile("^\"([^\"]+)\"\\s+--desktop(?:\\s+--minimized)?\\s*$", Pattern.CASE_INSENSITIVE);
    record CommandResult(int exitCode, String output) { }
    @FunctionalInterface interface CommandRunner { CommandResult run(List<String> command) throws IOException, InterruptedException; }
    private final boolean windows;
    private final Path launcher;
    private final CommandRunner runner;

    public LegacyWindowsStartupCleanup() {
        this(System.getProperty("os.name", "").startsWith("Windows"), packagedLauncher(), LegacyWindowsStartupCleanup::runCommand);
    }

    LegacyWindowsStartupCleanup(boolean windows, Path launcher, CommandRunner runner) {
        this.windows = windows;
        this.launcher = launcher;
        this.runner = runner;
    }

    public boolean removeIfOwned() throws IOException, InterruptedException {
        // Development runs and builds never change the current user's startup settings.
        if (!windows || launcher == null) return false;
        CommandResult query = runner.run(List.of("reg.exe", "query", RUN_KEY, "/v", ENTRY));
        if (query.exitCode() != 0 || query.output() == null) return false;
        Matcher value = VALUE.matcher(query.output());
        if (!value.find() || !isOwnCommand(value.group(1).trim())) return false;
        CommandResult deleted = runner.run(List.of("reg.exe", "delete", RUN_KEY, "/v", ENTRY, "/f"));
        if (deleted.exitCode() != 0) throw new IOException("Windows could not remove the bridge's old startup entry.");
        return true;
    }

    private boolean isOwnCommand(String command) {
        if (command.isEmpty()) return true; // Disabled marker authored by the previous installer.
        Matcher match = COMMAND.matcher(command);
        if (!match.matches()) return false;
        try {
            Path executable = Path.of(match.group(1)).toAbsolutePath().normalize();
            return executable.equals(launcher.toAbsolutePath().normalize())
                    || executable.getFileName().toString().equalsIgnoreCase("CDAC Token Bridge.exe");
        } catch (RuntimeException invalid) { return false; }
    }

    private static Path packagedLauncher() {
        String value = System.getProperty("jpackage.app-path");
        if (value == null || value.isBlank()) return null;
        Path path = Path.of(value).toAbsolutePath().normalize();
        return path.toString().toLowerCase(Locale.ROOT).endsWith(".exe") ? path : null;
    }

    private static CommandResult runCommand(List<String> arguments) throws IOException, InterruptedException {
        Process process = new ProcessBuilder(arguments).redirectErrorStream(true).start();
        if (!process.waitFor(10, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new IOException("Windows did not respond to the startup cleanup request.");
        }
        try (InputStream output = process.getInputStream()) {
            return new CommandResult(process.exitValue(), new String(output.readNBytes(4096), Charset.defaultCharset()));
        }
    }
}
