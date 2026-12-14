package in.cdac.pkcs11_library.config;

import in.cdac.pkcs11_library.model.SessionInfo;
import in.cdac.pkcs11_library.service.LogoutService;
import in.cdac.pkcs11_library.service.SessionService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;

/**
 * Logs the token out automatically when a session has stayed open too long
 * (for example when the browser was closed before the plugin could log out).
 * The limit is app.session.max-minutes (default 5).
 */
@Configuration
@EnableScheduling
public class SessionWatchdog {

    private static final Logger log = LoggerFactory.getLogger(SessionWatchdog.class);

    private final SessionService sessionService;
    private final LogoutService logoutService;

    @Value("${app.session.max-minutes:5}")
    private long maxMinutes;

    private SessionInfo watched;
    private long since;

    public SessionWatchdog(SessionService sessionService, LogoutService logoutService) {
        this.sessionService = sessionService;
        this.logoutService = logoutService;
    }

    @Scheduled(fixedDelay = 30_000)
    public synchronized void check() {

        SessionInfo current = sessionService.getSession();
        long now = System.currentTimeMillis();

        if (current == null) {
            watched = null;
            return;
        }

        // A session we have not seen before: start counting.
        if (current != watched) {
            watched = current;
            since = now;
            return;
        }

        if (now - since > maxMinutes * 60_000L) {
            try {
                logoutService.logout();
                log.info("Token session closed automatically after {} minutes.", maxMinutes);
            } catch (Exception e) {
                log.warn("Automatic logout failed: {}", e.toString());
            }
            watched = null;
        }
    }
}
