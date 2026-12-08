package in.cdac.pkcs11_library.desktop;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Optional;

/** OS-owned per-user lock: an interrupted process cannot leave a stale locked instance. */
public final class BridgeInstanceLock implements AutoCloseable {
    private final FileChannel channel;
    private final FileLock lock;

    private BridgeInstanceLock(FileChannel channel, FileLock lock) {
        this.channel = channel;
        this.lock = lock;
    }

    public static Optional<BridgeInstanceLock> acquire(Path directory) throws IOException {
        Files.createDirectories(directory);
        FileChannel channel = FileChannel.open(directory.resolve("desktop.lock"), StandardOpenOption.CREATE, StandardOpenOption.WRITE);
        try {
            FileLock lock = channel.tryLock();
            if (lock != null) return Optional.of(new BridgeInstanceLock(channel, lock));
        } catch (OverlappingFileLockException duplicate) {
            // A second launcher in this JVM is treated the same as a second process.
        } catch (IOException exception) {
            channel.close();
            throw exception;
        }
        channel.close();
        return Optional.empty();
    }

    @Override public void close() throws IOException {
        try { if (lock.isValid()) lock.release(); }
        finally { channel.close(); }
    }
}
