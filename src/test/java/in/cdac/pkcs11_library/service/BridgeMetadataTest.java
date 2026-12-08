package in.cdac.pkcs11_library.service;

import org.junit.jupiter.api.Test;
import org.springframework.boot.info.BuildProperties;

import java.util.Optional;
import java.util.Properties;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class BridgeMetadataTest {
    @Test
    void usesPackagedBuildVersionAndStableIdentityForThisInstance() {
        Properties properties = new Properties();
        properties.setProperty("version", "0.2.3");
        BridgeMetadata metadata = new BridgeMetadata(Optional.of(new BuildProperties(properties)));
        assertThat(metadata.identity().version()).isEqualTo("0.2.3");
        assertThat(metadata.identity().application()).isEqualTo("cdac-token-bridge");
        assertThat(metadata.identity().apiVersion()).isEqualTo(2);
        assertThat(metadata.identity().status()).isEqualTo("ready");
        assertThat(metadata.identity()).isSameAs(metadata.identity());
        assertThat(UUID.fromString(metadata.identity().instanceId())).isNotNull();
    }

    @Test
    void developmentWithoutBuildMetadataStillHasVersionAndDistinctInstances() {
        BridgeMetadata first = new BridgeMetadata(Optional.empty());
        BridgeMetadata second = new BridgeMetadata(Optional.empty());
        assertThat(first.identity().version()).isEqualTo("0.2.0");
        assertThat(first.identity().instanceId()).isNotEqualTo(second.identity().instanceId());
    }

    @Test
    void blankBuildVersionUsesTheDevelopmentVersion() {
        Properties properties = new Properties();
        properties.setProperty("version", "   ");
        assertThat(new BridgeMetadata(Optional.of(new BuildProperties(properties))).identity().version())
                .isEqualTo("0.2.0");
    }
}
