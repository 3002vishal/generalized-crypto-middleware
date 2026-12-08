package in.cdac.pkcs11_library.controller;

import in.cdac.pkcs11_library.service.BridgeMetadata;
import in.cdac.pkcs11_library.service.BridgeMetadata.BridgeIdentity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** Local desktop launchers can identify an existing bridge without website-origin credentials. */
@RestController
public class BridgeIdentityController {
    private final BridgeMetadata metadata;

    public BridgeIdentityController(BridgeMetadata metadata) { this.metadata = metadata; }

    @GetMapping("/bridge/identity")
    public BridgeIdentity identity() { return metadata.identity(); }
}
