package in.cdac.pkcs11_library.service;

import in.cdac.pkcs11_library.model.TokenInfo;
import in.cdac.pkcs11_library.model.Vendor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@Service
public class VendorScannerService {
    private static final Logger log = LoggerFactory.getLogger(VendorScannerService.class);
    private final List<Vendor> supportedVendors;
    // Keep native handles alive for the process lifetime. Scanning must not unload
    // or finalize a library which can also be used by a signing provider.
    private final Map<String, TokenService> libraries = new LinkedHashMap<>();

    public VendorScannerService(@Value("${bridge.pkcs11-libraries:}") String configuredLibraries) {
        Map<String, Vendor> vendors = new LinkedHashMap<>();

        // Feitian / ePass2003
        add(vendors, "ePass2003", "C:\\Windows\\System32\\eps2003csp11.dll");
        add(vendors, "ePass2003-PF", "C:\\Program Files\\ePass2003\\pkcs11\\eps2003pkiP11.dll");

        // Hypersecu HYP2003
        add(vendors, "HYP2003", "C:\\Windows\\System32\\hyp2003csp11.dll");
        add(vendors, "HYP2003-Alt", "C:\\Windows\\System32\\HYP2003_PKCS11.dll");

        // WatchData ProxKey
        add(vendors, "WatchData", "C:\\Windows\\System32\\SignatureP11.dll");
        add(vendors, "WatchData-Alt", "C:\\Windows\\System32\\wdpkcs.dll");
        add(vendors, "WatchData-PF", "C:\\Program Files\\Watchdata\\Watchdata ProxKey CSP\\SignatureP11.dll");

        // Longmai mToken (CryptoID / GM3000)
        add(vendors, "mToken", "C:\\Windows\\System32\\CryptoIDA_pkcs11.dll");
        add(vendors, "mToken-Alt", "C:\\Windows\\System32\\mtoken_pkcs11.dll");
        add(vendors, "mToken-GM3000", "C:\\Windows\\System32\\gm3000_pkcs11.dll");

        // SafeNet / Thales eToken
        add(vendors, "eToken", "C:\\Windows\\System32\\eTPKCS11.dll");
        add(vendors, "eToken-PF", "C:\\Program Files\\SafeNet\\Authentication\\SAC\\x64\\eTPKCS11.dll");

        // InnaITKey
        add(vendors, "InnaIT", "C:\\Windows\\System32\\InnaITPKCS11Driver.dll");

        // SafeSign / StarKey / TrustKey
        add(vendors, "SafeSign", "C:\\Windows\\System32\\aetpkss1.dll");
        add(vendors, "StarSign", "C:\\Windows\\System32\\StarSignPKCS11.dll");
        add(vendors, "TrustKey", "C:\\Windows\\System32\\trustkey_pkcs11.dll");

        // eMudhra Custom
        add(vendors, "eMudhra", "C:\\Program Files\\eMudhra\\emudhra-pkcs11.dll");

        // Gemalto & Bit4id
        add(vendors, "Gemalto", "C:\\Windows\\System32\\gclib.dll");
        add(vendors, "Bit4id", "C:\\Windows\\System32\\bit4xpki.dll");

        for (String entry : configuredLibraries.split(";")) {
            if (entry.isBlank()) {
                continue;
            }
            String[] parts = entry.split("=", 2);
            if (parts.length != 2 || parts[0].isBlank() || parts[1].isBlank()
                    || !Path.of(parts[1].trim()).isAbsolute()) {
                throw new IllegalArgumentException(
                        "bridge.pkcs11-libraries must contain Name=absolutePath entries separated by semicolons.");
            }
            add(vendors, parts[0].trim(), parts[1].trim());
        }
        supportedVendors = List.copyOf(vendors.values());
    }

    private static void add(Map<String, Vendor> vendors, String name, String path) {
        vendors.put(Path.of(path).toAbsolutePath().normalize().toString().toLowerCase(Locale.ROOT),
                new Vendor(name, path));
    }

    public synchronized List<TokenInfo> scan() {
        List<TokenInfo> connectedTokens = new ArrayList<>();
        for (Vendor vendor : supportedVendors) {
            if (!Files.isRegularFile(Path.of(vendor.getDllPath()))) {
                continue;
            }
            try {
                TokenService tokenService = libraries.computeIfAbsent(vendor.getDllPath(), TokenService::new);
                for (TokenInfo token : tokenService.getSlots()) {
                    connectedTokens.add(new TokenInfo(vendor, token.getSlotId(), token.getLabel(),
                            token.getManufacturer(), token.getModel(), token.getSerialNumber()));
                }
            } catch (Exception | LinkageError error) {
                // One missing dependency or wrong-bitness DLL must not hide other tokens.
                log.warn("Unable to scan token driver {}: {}", vendor.getName(), error.getMessage());
            }
        }
        return connectedTokens;
    }
}
