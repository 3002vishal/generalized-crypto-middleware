package in.cdac.pkcs11_library.desktop;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;

/** Kept separate from JFrame so the two-control view can be checked without displaying a window. */
final class BridgeDesktopControls extends JPanel {
    private final JButton start = new JButton("Start");
    private final JButton stop = new JButton("Stop");

    BridgeDesktopControls(Runnable onStart, Runnable onStop) {
        super(new FlowLayout(FlowLayout.CENTER, 14, 0));
        setBorder(new EmptyBorder(20, 24, 20, 24));
        start.setPreferredSize(new Dimension(100, 36));
        stop.setPreferredSize(new Dimension(100, 36));
        start.addActionListener(event -> onStart.run());
        stop.addActionListener(event -> onStop.run());
        add(start);
        add(stop);
        update(false, false);
    }

    void update(boolean busy, boolean ownsBackend) {
        start.setEnabled(!busy && !ownsBackend);
        stop.setEnabled(!busy && ownsBackend);
    }
}
