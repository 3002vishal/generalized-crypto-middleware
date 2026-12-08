package in.cdac.pkcs11_library.config;

import in.cdac.pkcs11_library.desktop.BridgeLifecycle;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.boot.web.servlet.server.ConfigurableServletWebServerFactory;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;

import java.net.InetAddress;
import java.net.UnknownHostException;

/** Product transport is fixed even when old environment, CLI, or saved settings contain another port. */
@Configuration(proxyBeanMethods = false)
public class FixedBridgePortConfiguration implements WebServerFactoryCustomizer<ConfigurableServletWebServerFactory>, Ordered {
    @Override
    public void customize(ConfigurableServletWebServerFactory factory) {
        factory.setPort(BridgeLifecycle.PORT);
        try { factory.setAddress(InetAddress.getByName("127.0.0.1")); }
        catch (UnknownHostException impossible) { throw new IllegalStateException("IPv4 loopback is unavailable.", impossible); }
    }

    @Override public int getOrder() { return Ordered.LOWEST_PRECEDENCE; }
}
