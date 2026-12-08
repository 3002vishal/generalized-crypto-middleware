package in.cdac.pkcs11_library.desktop;

import java.nio.file.Path;

/** Only writable log/data locations remain; old saved port preferences are deliberately ignored. */
public record DesktopSettings(Path directory) {
    public Path logsDirectory() { return directory.resolve("logs"); }
}
