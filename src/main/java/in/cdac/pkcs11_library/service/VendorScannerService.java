package in.cdac.pkcs11_library.service;

import in.cdac.pkcs11_library.model.TokenInfo;
import in.cdac.pkcs11_library.model.Vendor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.FileVisitOption;
import java.nio.file.FileVisitResult;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

@Service
public class VendorScannerService {

    public List<TokenInfo> connectedTokens = new ArrayList<>();

    @Value("${pkcs11.vendor.paths:C:\\Windows\\System32;C:\\Windows\\SysWOW64;C:\\Program Files;C:\\Program Files (x86)}")
    private String vendorPaths;

    public List<Vendor> discoverInstalledVendors(List<String> configuredPaths) {
        Set<String> dllPaths = new LinkedHashSet<>();

        for (String configuredPath : configuredPaths) {
            if (configuredPath == null || configuredPath.isBlank()) {
                continue;
            }

            Path path = Paths.get(configuredPath.trim());
            if (!Files.exists(path)) {
                continue;
            }

            if (Files.isRegularFile(path) && path.toString().toLowerCase(Locale.ROOT).endsWith(".dll")) {
                // Explicitly configured libraries may use vendor-specific filenames.
                dllPaths.add(path.toString());
                continue;
            }

            try {
                Files.walkFileTree(path, EnumSet.noneOf(FileVisitOption.class), 3,
                        new SimpleFileVisitor<Path>() {
                            @Override
                            public FileVisitResult visitFile(Path file, BasicFileAttributes attributes) {
                                if (attributes.isRegularFile()
                                        && file.toString().toLowerCase(Locale.ROOT).endsWith(".dll")
                                        && isLikelyPkcs11Library(file)) {
                                    dllPaths.add(file.toString());
                                }
                                return FileVisitResult.CONTINUE;
                            }

                            @Override
                            public FileVisitResult visitFileFailed(Path file, IOException exception) {
                                System.out.println("Unable to scan path. Skipping: " + file);
                                return FileVisitResult.CONTINUE;
                            }

                            @Override
                            public FileVisitResult postVisitDirectory(Path directory, IOException exception) {
                                if (exception != null) {
                                    System.out.println("Unable to finish scanning directory: " + directory);
                                }
                                return FileVisitResult.CONTINUE;
                            }
                        });
            } catch (IOException ex) {
                System.out.println("Unable to scan directory: " + path);
            }
        }

        List<Vendor> vendors = new ArrayList<>();
        for (String dllPath : dllPaths) {
            vendors.add(new Vendor(extractVendorName(dllPath), dllPath));
        }

        return vendors;
    }

    private List<String> getConfiguredSearchPaths() {
        List<String> searchPaths = new ArrayList<>();

        if (vendorPaths != null && !vendorPaths.isBlank()) {
            for (String segment : vendorPaths.split("[;,]")) {
                if (!segment.isBlank()) {
                    searchPaths.add(segment.trim());
                }
            }
        }

        if (searchPaths.isEmpty()) {
            String systemRoot = System.getenv("SystemRoot");
            if (systemRoot != null && !systemRoot.isBlank()) {
                searchPaths.add(Paths.get(systemRoot, "System32").toString());
                searchPaths.add(Paths.get(systemRoot, "SysWOW64").toString());
            }

            String programFiles = System.getenv("ProgramFiles");
            if (programFiles != null && !programFiles.isBlank()) {
                searchPaths.add(programFiles);
            }

            String programFilesX86 = System.getenv("ProgramFiles(x86)");
            if (programFilesX86 != null && !programFilesX86.isBlank()) {
                searchPaths.add(programFilesX86);
            }
        }

        return searchPaths;
    }

    private List<Vendor> getSupportedVendors(){
        return discoverInstalledVendors(getConfiguredSearchPaths());
    }

    private boolean isLikelyPkcs11Library(Path dllPath) {
        String normalized = dllPath.getFileName().toString().toLowerCase(Locale.ROOT);
        return normalized.contains("pkcs11")
                || normalized.contains("p11")
                || normalized.contains("cryptoki")
                || normalized.equals("aetpkss1.dll")
                || normalized.startsWith("eps2003");
    }

    private String extractVendorName(String dllPath) {
        String fileName = Paths.get(dllPath).getFileName().toString();
        String nameWithoutExtension = fileName.replaceFirst("(?i)\\.dll$", "");
        String cleaned = nameWithoutExtension
                .replaceAll("(?i)(pkcs11|p11|cryptoki|token|signature|sign)", " ")
                .replaceAll("[^a-zA-Z0-9]+", " ")
                .trim();

        if (cleaned.isBlank()) {
            return "Vendor";
        }

        StringBuilder builder = new StringBuilder();
        String[] parts = cleaned.split("\\s+");
        for (String part : parts) {
            if (part.isBlank()) {
                continue;
            }
            builder.append(Character.toUpperCase(part.charAt(0)))
                    .append(part.substring(1).toLowerCase(Locale.ROOT));
            builder.append(" ");
        }

        return builder.toString().trim();
    }

    public List<TokenInfo> scan() {
        List<TokenInfo> connectedTokens = new ArrayList<>();
        for (Vendor vendor : getSupportedVendors()) {

            System.out.println("\nScanning Vendor : " + vendor.getName());

            File dll = new File(vendor.getDllPath());

            if (!dll.exists()) {
                System.out.println("Library not found. Skipping...");
                continue;
            }

            try {
                TokenService tokenService = new TokenService(vendor.getDllPath());
                tokenService.initialize();

                try {
                    List<TokenInfo> tokens = tokenService.getSlots();
                    for (TokenInfo token : tokens) {
                        TokenInfo vendorToken = new TokenInfo(
                                vendor,
                                token.getSlotId(),
                                token.getLabel(),
                                token.getManufacturer(),
                                token.getModel(),
                                token.getSerialNumber()
                        );
                        connectedTokens.add(vendorToken);
                    }
                } finally {
                    tokenService.finalizeLibrary();
                }
            }
            catch (Exception | UnsatisfiedLinkError ex) {
                System.out.println("Unable to scan vendor: " + vendor.getName()
                        + " (" + vendor.getDllPath() + "). Skipping: " + ex.getMessage());
            }
        }
        return connectedTokens;
    }
}
