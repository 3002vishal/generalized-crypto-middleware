package in.cdac.pkcs11_library.service;

import org.springframework.boot.info.BuildProperties;
import org.springframework.stereotype.Service;

import java.util.Optional;
import java.util.UUID;

/** Non-sensitive identity information used to recognize a compatible local bridge. */
@Service
public class BridgeMetadata {
    public static final String APPLICATION = "cdac-token-bridge";
    public static final String FALLBACK_VERSION = "0.2.0";
    public static final int API_VERSION = 2;

    private final BridgeIdentity identity;

    public BridgeMetadata(Optional<BuildProperties> buildProperties) {
        String version = buildProperties.map(BuildProperties::getVersion)
                .filter(value -> !value.isBlank()).orElse(FALLBACK_VERSION);
        identity = new BridgeIdentity("ready", APPLICATION, version, API_VERSION, UUID.randomUUID().toString());
    }

    public BridgeIdentity identity() { return identity; }

    public record BridgeIdentity(String status, String application, String version, int apiVersion,
                                 String instanceId) { }
}
