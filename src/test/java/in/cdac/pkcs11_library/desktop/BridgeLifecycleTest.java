package in.cdac.pkcs11_library.desktop;

import org.junit.jupiter.api.Test;
import org.springframework.boot.web.server.PortInUseException;

import java.io.IOException;
import java.util.concurrent.atomic.AtomicInteger;

import static in.cdac.pkcs11_library.desktop.BridgeLifecycle.*;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class BridgeLifecycleTest {
    @Test
    void startsOnceAndStopsOnlyTheBackendItOwns() throws Exception {
        AutoCloseable backend = mock(AutoCloseable.class);
        Starter starter = mock(Starter.class);
        when(starter.start(8080)).thenReturn(backend);
        BridgeLifecycle controls = new BridgeLifecycle(starter, port -> new ProbeResult(PortState.FREE, null), "0.1.0", 8080);
        assertThat(controls.start(8080).state()).isEqualTo(State.RUNNING);
        assertThat(controls.ownsBackend()).isTrue();
        assertThat(controls.status().address()).isEqualTo("http://127.0.0.1:8080");
        controls.start(8080);
        verify(starter, times(1)).start(8080);
        assertThat(controls.stop().state()).isEqualTo(State.STOPPED);
        controls.stop();
        verify(backend, times(1)).close();
        assertThat(controls.ownsBackend()).isFalse();
    }

    @Test
    void recognizesAnExistingBridgeWithoutTakingOwnershipOrStoppingIt() throws Exception {
        Starter starter = mock(Starter.class);
        BridgeLifecycle controls = new BridgeLifecycle(starter, port -> new ProbeResult(PortState.BRIDGE, "0.1.2"), "0.1.0", 8080);
        Status found = controls.start(8080);
        assertThat(found.state()).isEqualTo(State.EXISTING);
        assertThat(found.version()).isEqualTo("0.1.2");
        assertThat(found.message()).contains("existing window", "stop it");
        controls.stop();
        controls.close();
        verifyNoInteractions(starter);
        assertThat(controls.ownsBackend()).isFalse();
    }

    @Test
    void reportsForeignPortWithoutChangingPortOrStartingAnotherServer() throws Exception {
        Starter starter = mock(Starter.class);
        BridgeLifecycle controls = new BridgeLifecycle(starter,
                port -> new ProbeResult(PortState.OTHER, null), "0.2.0", 8080);
        assertThat(controls.start(8080).state()).isEqualTo(State.PORT_CONFLICT);
        assertThat(controls.status().message()).contains("8080", "another application", "has not stopped").doesNotContain("different port");
        verifyNoInteractions(starter);
        assertThatThrownBy(() -> controls.start(18080)).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("fixed port 8080");
    }

    @Test
    void handlesBindRaceAfterSuccessfulPortProbe() throws Exception {
        Starter starter = mock(Starter.class);
        when(starter.start(8080)).thenThrow(new RuntimeException("Failed startup", new PortInUseException(8080)));
        BridgeLifecycle controls = new BridgeLifecycle(starter, port -> new ProbeResult(PortState.FREE, null), "0.1.0", 8080);
        assertThat(controls.start(8080).state()).isEqualTo(State.PORT_CONFLICT);
        assertThat(controls.ownsBackend()).isFalse();
    }

    @Test
    void failedStartIsReportedWithoutLeakingTechnicalException() {
        AtomicInteger attempts = new AtomicInteger();
        BridgeLifecycle controls = new BridgeLifecycle(port -> { attempts.incrementAndGet(); throw new IOException("secret config details"); },
                port -> new ProbeResult(PortState.FREE, null), "0.1.0", 8080);
        assertThat(controls.start(8080).state()).isEqualTo(State.ERROR);
        assertThat(controls.status().message()).contains("Close and reopen").doesNotContain("secret config details");
        assertThat(attempts.get()).isEqualTo(1);
        assertThat(controls.ownsBackend()).isFalse();
    }

    @Test
    void preventsInvalidPortsBeforeAnyNetworkOrStartupAction() {
        Starter starter = mock(Starter.class);
        Probe probe = mock(Probe.class);
        BridgeLifecycle controls = new BridgeLifecycle(starter, probe, "0.1.0", 8080);
        assertThatThrownBy(() -> controls.start(80)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> controls.start(65536)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new BridgeLifecycle(starter, probe, "0.2.0", 9090)).isInstanceOf(IllegalArgumentException.class);
        verifyNoInteractions(starter, probe);
    }
}
