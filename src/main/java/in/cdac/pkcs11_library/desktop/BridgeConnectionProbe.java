package in.cdac.pkcs11_library.desktop;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.ByteArrayOutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;

/** Identifies an existing listener without accessing a token or any private signing endpoint. */
public final class BridgeConnectionProbe implements BridgeLifecycle.Probe {
    private final HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(1))
            .followRedirects(HttpClient.Redirect.NEVER).build();
    private final ObjectMapper json = new ObjectMapper();

    @Override
    public BridgeLifecycle.ProbeResult inspect(int port) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress("127.0.0.1", port), 500);
        } catch (IOException unavailable) {
            return new BridgeLifecycle.ProbeResult(BridgeLifecycle.PortState.FREE, null);
        }
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/bridge/identity"))
                    .timeout(Duration.ofSeconds(2)).GET().build();
            CompletableFuture<HttpResponse<byte[]>> pending = client.sendAsync(request, info -> new IdentityBody());
            HttpResponse<byte[]> response;
            try {
                response = pending.get(2, TimeUnit.SECONDS);
            } finally {
                if (!pending.isDone()) pending.cancel(true);
            }
            if (response.statusCode() == 200) {
                JsonNode info = json.readTree(response.body());
                if ("cdac-token-bridge".equals(info.path("application").asText())
                        && "ready".equals(info.path("status").asText()) && info.path("apiVersion").asInt() >= 1
                        && !info.path("version").asText().isBlank()) {
                    return new BridgeLifecycle.ProbeResult(BridgeLifecycle.PortState.BRIDGE, info.path("version").asText());
                }
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (Exception ignored) {
            // A listening service which cannot identify itself is never treated as our bridge.
        }
        return new BridgeLifecycle.ProbeResult(BridgeLifecycle.PortState.OTHER, null);
    }

    /** A foreign service cannot make a desktop startup read an unlimited response body. */
    private static final class IdentityBody implements HttpResponse.BodySubscriber<byte[]> {
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private Flow.Subscription subscription;

        @Override public CompletionStage<byte[]> getBody() { return result; }
        @Override public void onSubscribe(Flow.Subscription value) {
            subscription = value;
            subscription.request(1);
        }
        @Override public void onNext(List<ByteBuffer> buffers) {
            for (ByteBuffer buffer : buffers) {
                if (buffer.remaining() > 4096 - bytes.size()) {
                    subscription.cancel();
                    result.completeExceptionally(new IOException("Unexpected bridge identity response size."));
                    return;
                }
                byte[] data = new byte[buffer.remaining()];
                buffer.get(data);
                bytes.writeBytes(data);
            }
            subscription.request(1);
        }
        @Override public void onError(Throwable error) { result.completeExceptionally(error); }
        @Override public void onComplete() { result.complete(bytes.toByteArray()); }
    }
}
