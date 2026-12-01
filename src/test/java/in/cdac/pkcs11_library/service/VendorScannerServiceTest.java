package in.cdac.pkcs11_library.service;

import in.cdac.pkcs11_library.model.Vendor;
import in.cdac.pkcs11_library.model.TokenInfo;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileVisitResult;
import java.nio.file.FileVisitor;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class VendorScannerServiceTest {

    @TempDir
    Path tempDir;

    @Test
    void shouldExcludeUnrelatedWindowsLibrariesFromDirectoryDiscovery() throws IOException {
        List<String> providerNames = List.of(
                "MyVendorPkcs11.dll", "AnotherP11.dll", "cryptoki.dll",
                "aetpkss1.dll", "eps2003.dll");
        for (String name : providerNames) {
            Files.createFile(tempDir.resolve(name));
        }
        for (String name : List.of(
                "AppXStreamingDataSourcePS.dll", "TokenBroker.dll", "SignatureStub.dll",
                "aetpksse.dll", "aetpkssw.dll")) {
            Files.createFile(tempDir.resolve(name));
        }

        List<Vendor> vendors = new VendorScannerService()
                .discoverInstalledVendors(List.of(tempDir.toString()));

        assertThat(vendors)
                .extracting(vendor -> Path.of(vendor.getDllPath()).getFileName().toString())
                .containsExactlyInAnyOrderElementsOf(providerNames);
    }

    @Test
    void shouldHonorExplicitDllPathsWithNonstandardNames() throws IOException {
        Path dll = Files.createFile(tempDir.resolve("vendor-module.dll"));

        List<Vendor> vendors = new VendorScannerService()
                .discoverInstalledVendors(List.of(dll.toString()));

        assertThat(vendors).extracting(Vendor::getDllPath).containsExactly(dll.toString());
    }

    @Test
    void shouldKeepTokensAndContinueScanningWhenAVendorIsMissingNativeFunctions() throws IOException {
        Path firstDll = Files.createFile(tempDir.resolve("first-pkcs11.dll"));
        Path brokenDll = Files.createFile(tempDir.resolve("broken-pkcs11.dll"));
        Path lastDll = Files.createFile(tempDir.resolve("last-pkcs11.dll"));
        VendorScannerService service = new VendorScannerService();
        ReflectionTestUtils.setField(service, "vendorPaths",
                firstDll + ";" + brokenDll + ";" + lastDll);

        try (var tokenServices = mockConstruction(TokenService.class, (tokenService, context) -> {
            if (context.arguments().get(0).equals(brokenDll.toString())) {
                doThrow(new UnsatisfiedLinkError("Error looking up function 'C_Initialize'"))
                        .when(tokenService).initialize();
            } else {
                when(tokenService.getSlots()).thenReturn(List.of(
                        new TokenInfo(1L, "Test Token", "Vendor", "Model", "Serial")));
            }
        })) {
            List<TokenInfo> tokens = service.scan();

            assertThat(tokens).extracting(token -> token.getVendor().getDllPath())
                    .containsExactly(firstDll.toString(), lastDll.toString());
            assertThat(tokens).extracting(TokenInfo::getLabel)
                    .containsExactly("Test Token", "Test Token");
            assertThat(tokenServices.constructed()).hasSize(3);
            verify(tokenServices.constructed().get(0)).finalizeLibrary();
            verify(tokenServices.constructed().get(1), never()).getSlots();
            verify(tokenServices.constructed().get(1), never()).finalizeLibrary();
            verify(tokenServices.constructed().get(2)).finalizeLibrary();
        }
    }

    @Test
    void shouldContinueDiscoveringLibrariesAfterAnInaccessibleDirectory() throws IOException {
        Path root = Path.of("vendor-root");
        Path blocked = root.resolve("protected");
        Path dll = root.resolve("MyVendorPkcs11.dll");
        BasicFileAttributes attributes = mock(BasicFileAttributes.class);
        when(attributes.isRegularFile()).thenReturn(true);

        List<Vendor> vendors;
        try (var files = mockStatic(Files.class)) {
            files.when(() -> Files.exists(root)).thenReturn(true);
            files.when(() -> Files.walkFileTree(eq(root), anySet(), eq(3), any()))
                    .thenAnswer(invocation -> {
                        FileVisitor<Path> visitor = invocation.getArgument(3);
                        assertThat(visitor.visitFileFailed(blocked,
                                new AccessDeniedException(blocked.toString())))
                                .isEqualTo(FileVisitResult.CONTINUE);
                        visitor.visitFile(dll, attributes);
                        assertThat(visitor.postVisitDirectory(root,
                                new AccessDeniedException(root.toString())))
                                .isEqualTo(FileVisitResult.CONTINUE);
                        return root;
                    });

            vendors = new VendorScannerService().discoverInstalledVendors(List.of(root.toString()));
        }

        assertThat(vendors).extracting(Vendor::getDllPath).containsExactly(dll.toString());
    }

    @Test
    void shouldDiscoverInstalledVendorLibrariesFromConfiguredDirectories() throws IOException {
        Path firstDir = Files.createTempDirectory("vendor-one");
        Path secondDir = Files.createTempDirectory("vendor-two");

        Path firstDll = firstDir.resolve("MyVendorPkcs11.dll");
        Path secondDll = secondDir.resolve("AnotherP11.dll");

        Files.writeString(firstDll, "fake-dll");
        Files.writeString(secondDll, "fake-dll");

        VendorScannerService service = new VendorScannerService();

        List<Vendor> vendors = service.discoverInstalledVendors(
                List.of(firstDir.toString(), secondDir.toString())
        );

        assertThat(vendors)
                .extracting(Vendor::getDllPath)
                .containsExactlyInAnyOrder(firstDll.toString(), secondDll.toString());
    }

    @Test
    void shouldStoreEscapedWindowsVendorPathsInApplicationProperties() throws IOException {
        String properties = Files.readString(Path.of("src/main/resources/application.properties"));

        assertThat(properties)
                .contains("C:\\\\Windows\\\\System32")
                .contains("C:\\\\Windows\\\\SysWOW64");
    }
}
