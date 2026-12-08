package in.cdac.pkcs11_library.desktop;

import org.springframework.boot.web.server.PortInUseException;

/** Owns only the backend started by this desktop process. Never terminates another process. */
public final class BridgeLifecycle implements AutoCloseable {
    public static final int PORT = 8080;
    public enum State { STOPPED, RUNNING, EXISTING, PORT_CONFLICT, ERROR }
    public enum PortState { FREE, BRIDGE, OTHER }
    public record ProbeResult(PortState state, String version) { }
    public record Status(State state, int port, String version, String message) {
        public String address() { return "http://127.0.0.1:" + port; }
    }
    @FunctionalInterface public interface Starter { AutoCloseable start(int port) throws Exception; }
    @FunctionalInterface public interface Probe { ProbeResult inspect(int port) throws Exception; }

    private final Starter starter;
    private final Probe probe;
    private final String localVersion;
    private AutoCloseable backend;
    private Status status;

    public BridgeLifecycle(Starter starter, Probe probe, String localVersion, int initialPort) {
        this.starter = starter;
        this.probe = probe;
        this.localVersion = localVersion;
        validatePort(initialPort);
        status = new Status(State.STOPPED, initialPort, localVersion, "Bridge stopped.");
    }

    public synchronized Status start(int port) {
        validatePort(port);
        if (backend != null) return status;
        try {
            ProbeResult found = probe.inspect(port);
            if (found.state() == PortState.BRIDGE) {
                status = new Status(State.EXISTING, port, found.version(),
                        "A bridge is already running on port 8080. Use its existing window to stop it before starting this copy.");
                return status;
            }
            if (found.state() == PortState.OTHER) {
                return conflict(port);
            }
            backend = starter.start(port);
            status = new Status(State.RUNNING, port, localVersion, "Bridge connected. Ready to sign PDFs.");
        } catch (Exception exception) {
            if (hasPortConflict(exception)) return conflict(port);
            status = new Status(State.ERROR, port, localVersion,
                    "The bridge could not start. Close and reopen the application, then try again.");
        }
        return status;
    }

    public synchronized Status stop() {
        if (backend == null) return status;
        try {
            backend.close();
            backend = null;
            status = new Status(State.STOPPED, status.port(), localVersion, "Bridge stopped. You can start it again here.");
        } catch (Exception exception) {
            status = new Status(State.ERROR, status.port(), localVersion,
                    "The bridge did not stop cleanly. Close this application before restarting it.");
        }
        return status;
    }

    public synchronized boolean ownsBackend() { return backend != null; }
    public synchronized Status status() { return status; }

    @Override public synchronized void close() { stop(); }

    private Status conflict(int port) {
        status = new Status(State.PORT_CONFLICT, port, localVersion,
                "Port 8080 is used by another application. Close that application before starting the bridge. "
                        + "The bridge has not stopped or changed the other application.");
        return status;
    }

    private static boolean hasPortConflict(Throwable error) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause instanceof PortInUseException || cause instanceof java.net.BindException) return true;
        }
        return false;
    }

    private static void validatePort(int port) {
        if (port != PORT) throw new IllegalArgumentException("The bridge uses the fixed port 8080.");
    }
}
