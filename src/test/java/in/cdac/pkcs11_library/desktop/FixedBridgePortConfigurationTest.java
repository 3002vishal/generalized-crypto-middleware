package in.cdac.pkcs11_library.desktop;

import in.cdac.pkcs11_library.config.FixedBridgePortConfiguration;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.web.servlet.ServletWebServerFactoryAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.web.embedded.tomcat.TomcatServletWebServerFactory;

import static org.assertj.core.api.Assertions.assertThat;

class FixedBridgePortConfigurationTest {
    @Test
    void legacyEnvironmentAndServerPropertiesCannotOverrideProductTransport() {
        new WebApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(ServletWebServerFactoryAutoConfiguration.class))
                .withUserConfiguration(FixedBridgePortConfiguration.class)
                .withPropertyValues("server.port=18080", "server.address=0.0.0.0", "TOKEN_BRIDGE_PORT=28080")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    TomcatServletWebServerFactory factory = context.getBean(TomcatServletWebServerFactory.class);
                    assertThat(factory.getPort()).isEqualTo(8080);
                    assertThat(factory.getAddress().getHostAddress()).isEqualTo("127.0.0.1");
                });
    }
}
