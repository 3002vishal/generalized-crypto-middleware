package in.cdac.pkcs11_library.desktop;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;

import static in.cdac.pkcs11_library.desktop.BridgeLifecycle.PortState.*;
import static org.assertj.core.api.Assertions.assertThat;

class BridgeConnectionProbeTest {
    @Test
    void detectsAFreeLoopbackPort() throws Exception {
        int available;
        try (ServerSocket socket = new ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) {
            available = socket.getLocalPort();
        }
        assertThat(new BridgeConnectionProbe().inspect(available).state()).isEqualTo(FREE);
    }

    @Test
    void recognizesExactBridgeIdentityAndVersion() throws Exception {
        HttpServer server = server("{\"application\":\"cdac-token-bridge\",\"version\":\"0.1.0\",\"apiVersion\":1,\"status\":\"ready\"}");
        try {
            BridgeLifecycle.ProbeResult identity = new BridgeConnectionProbe().inspect(server.getAddress().getPort());
            assertThat(identity.state()).isEqualTo(BRIDGE);
            assertThat(identity.version()).isEqualTo("0.1.0");
        } finally { server.stop(0); }
    }

    @Test
    void foreignApplicationOrOversizedResponseIsNotClaimedAsBridge() throws Exception {
        HttpServer foreign = server("{\"status\":\"ready\",\"application\":\"another-app\"}");
        HttpServer oversized = server("x".repeat(5000));
        try {
            BridgeConnectionProbe probe = new BridgeConnectionProbe();
            assertThat(probe.inspect(foreign.getAddress().getPort()).state()).isEqualTo(OTHER);
            assertThat(probe.inspect(oversized.getAddress().getPort()).state()).isEqualTo(OTHER);
        } finally {
            foreign.stop(0);
            oversized.stop(0);
        }
    }

    private static HttpServer server(String body) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/bridge/identity", exchange -> {
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length);
            try (var output = exchange.getResponseBody()) { output.write(bytes); }
        });
        server.start();
        return server;
    }
}
