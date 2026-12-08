package in.cdac.pkcs11_library.desktop;

import in.cdac.pkcs11_library.Pkcs11LibraryApplication;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;

import javax.swing.*;
import java.awt.*;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.awt.image.BufferedImage;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Properties;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/** A manually controlled local bridge. Closing its window also stops its server. */
public final class BridgeDesktopApplication {
    private static final Logger log = LoggerFactory.getLogger(BridgeDesktopApplication.class);
    private final DesktopSettings settings;
    private final BridgeInstanceLock lock;
    private final BridgeLifecycle lifecycle;
    private final ExecutorService worker = Executors.newSingleThreadExecutor(runnable -> {
        Thread thread = new Thread(runnable, "bridge-desktop-controls");
        thread.setDaemon(true);
        return thread;
    });
    private final AtomicBoolean exiting = new AtomicBoolean();
    private final JFrame window = new JFrame("CDAC Token Bridge");
    private final BridgeDesktopControls controls = new BridgeDesktopControls(this::startBridge, this::stopBridge);
    private final String[] backendArguments;
    private boolean busy;

    private BridgeDesktopApplication(DesktopSettings settings, BridgeInstanceLock lock, String[] arguments) {
        this.settings = settings;
        this.lock = lock;
        backendArguments = arguments;
        lifecycle = new BridgeLifecycle(this::startBackend, new BridgeConnectionProbe(), applicationVersion(), BridgeLifecycle.PORT);
    }

    public static void launch(String[] arguments) {
        System.setProperty("java.awt.headless", "false");
        try {
            Path directory = userDirectory();
            Optional<BridgeInstanceLock> owner = BridgeInstanceLock.acquire(directory);
            try { UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName()); }
            catch (Exception ignored) { }
            if (owner.isEmpty()) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(null,
                        "CDAC Token Bridge is already open for this Windows user.\nUse its existing window to start or stop the bridge.",
                        "Bridge already open", JOptionPane.INFORMATION_MESSAGE));
                return;
            }
            SwingUtilities.invokeLater(() -> {
                try {
                    new BridgeDesktopApplication(new DesktopSettings(directory), owner.get(), arguments).show();
                } catch (RuntimeException error) {
                    try { owner.get().close(); } catch (Exception ignored) { }
                    JOptionPane.showMessageDialog(null, "The bridge window could not open. Close the application and try again.",
                            "CDAC Token Bridge", JOptionPane.ERROR_MESSAGE);
                }
            });
        } catch (Exception error) {
            SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(null,
                    "The bridge could not access its local application data folder.",
                    "CDAC Token Bridge", JOptionPane.ERROR_MESSAGE));
        }
    }

    private void show() {
        window.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        window.setResizable(false);
        window.setIconImage(iconImage());
        window.setContentPane(controls);
        window.pack();
        window.setLocationRelativeTo(null);
        window.addWindowListener(new WindowAdapter() {
            @Override public void windowClosing(WindowEvent event) { exit(); }
        });
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            lifecycle.close();
            try { lock.close(); } catch (Exception ignored) { }
        }, "bridge-desktop-shutdown"));
        controls.update(false, false);
        window.setVisible(true);
        // Migration only: there is no code path that enables Windows login startup.
        // It runs on the user's packaged application launch, never during a build.
        worker.execute(() -> {
            try { new LegacyWindowsStartupCleanup().removeIfOwned(); }
            catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
            catch (Exception error) { log.warn("Could not remove the bridge's legacy login startup entry."); }
        });
    }

    private AutoCloseable startBackend(int ignoredPort) throws Exception {
        Path logs = settings.logsDirectory();
        Files.createDirectories(logs);
        SpringApplication application = new SpringApplication(Pkcs11LibraryApplication.class);
        application.setHeadless(false);
        List<String> arguments = new ArrayList<>();
        for (String argument : backendArguments) {
            if (!argument.equals("--desktop") && !argument.equals("--minimized")
                    && !argument.startsWith("--server.port=") && !argument.startsWith("--server.address=")
                    && !argument.startsWith("--logging.file.name=")) arguments.add(argument);
        }
        arguments.add("--server.address=127.0.0.1");
        arguments.add("--server.port=" + BridgeLifecycle.PORT);
        arguments.add("--logging.file.name=" + logs.resolve("bridge.log"));
        ConfigurableApplicationContext context = application.run(arguments.toArray(String[]::new));
        return context::close;
    }

    private void startBridge() { runOperation(() -> lifecycle.start(BridgeLifecycle.PORT)); }
    private void stopBridge() { runOperation(() -> lifecycle.stop()); }

    private void runOperation(Runnable operation) {
        if (busy || exiting.get()) return;
        busy = true;
        controls.update(true, false);
        worker.execute(() -> {
            try { operation.run(); }
            finally {
                BridgeLifecycle.Status result = lifecycle.status();
                boolean ownsBackend = lifecycle.ownsBackend();
                SwingUtilities.invokeLater(() -> {
                    if (exiting.get()) return;
                    busy = false;
                    controls.update(false, ownsBackend);
                    if (result.state() != BridgeLifecycle.State.RUNNING
                            && result.state() != BridgeLifecycle.State.STOPPED) {
                        JOptionPane.showMessageDialog(window, result.message(), "CDAC Token Bridge",
                                result.state() == BridgeLifecycle.State.EXISTING ? JOptionPane.INFORMATION_MESSAGE : JOptionPane.ERROR_MESSAGE);
                    }
                });
            }
        });
    }

    private void exit() {
        if (!exiting.compareAndSet(false, true)) return;
        controls.update(true, false);
        worker.execute(() -> {
            lifecycle.close();
            try { lock.close(); } catch (Exception ignored) { }
            SwingUtilities.invokeLater(() -> {
                window.dispose();
                System.exit(0);
            });
            worker.shutdown();
        });
    }

    private static Path userDirectory() {
        String local = System.getenv("LOCALAPPDATA");
        return local == null || local.isBlank()
                ? Path.of(System.getProperty("user.home"), ".cdac", "TokenBridge")
                : Path.of(local, "CDAC", "TokenBridge");
    }

    private static String applicationVersion() {
        try (InputStream input = BridgeDesktopApplication.class.getResourceAsStream("/META-INF/build-info.properties")) {
            if (input != null) {
                Properties properties = new Properties();
                properties.load(input);
                return properties.getProperty("build.version", "development");
            }
        } catch (Exception ignored) { }
        return "development";
    }

    private static BufferedImage iconImage() {
        BufferedImage image = new BufferedImage(32, 32, BufferedImage.TYPE_INT_ARGB);
        Graphics2D graphics = image.createGraphics();
        try {
            graphics.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            graphics.setColor(new Color(0x3155B7));
            graphics.fillRoundRect(1, 1, 30, 30, 8, 8);
            graphics.setColor(Color.WHITE);
            graphics.setStroke(new BasicStroke(3));
            graphics.drawOval(8, 7, 9, 9);
            graphics.drawLine(16, 15, 24, 23);
            graphics.drawLine(21, 20, 18, 23);
        } finally { graphics.dispose(); }
        return image;
    }
}
