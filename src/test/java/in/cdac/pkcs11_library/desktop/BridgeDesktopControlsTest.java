package in.cdac.pkcs11_library.desktop;

import org.junit.jupiter.api.Test;

import javax.swing.*;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class BridgeDesktopControlsTest {
    @Test
    void containsOnlyStartAndStopAndStartsStopped() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            BridgeDesktopControls panel = new BridgeDesktopControls(() -> {}, () -> {});
            assertThat(panel.getComponents()).hasSize(2).allMatch(component -> component instanceof JButton);
            JButton start = (JButton) panel.getComponent(0);
            JButton stop = (JButton) panel.getComponent(1);
            assertThat(start.getText()).isEqualTo("Start");
            assertThat(stop.getText()).isEqualTo("Stop");
            assertThat(start.isEnabled()).isTrue();
            assertThat(stop.isEnabled()).isFalse();
        });
    }

    @Test
    void runningAndBusyStatesPreventInvalidCommands() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            AtomicInteger starts = new AtomicInteger();
            AtomicInteger stops = new AtomicInteger();
            BridgeDesktopControls panel = new BridgeDesktopControls(starts::incrementAndGet, stops::incrementAndGet);
            JButton start = (JButton) panel.getComponent(0);
            JButton stop = (JButton) panel.getComponent(1);
            start.doClick();
            stop.doClick();
            assertThat(starts.get()).isEqualTo(1);
            assertThat(stops.get()).isZero();
            panel.update(true, false);
            assertThat(start.isEnabled()).isFalse();
            assertThat(stop.isEnabled()).isFalse();
            panel.update(false, true);
            assertThat(start.isEnabled()).isFalse();
            assertThat(stop.isEnabled()).isTrue();
            stop.doClick();
            assertThat(stops.get()).isEqualTo(1);
        });
    }
}
