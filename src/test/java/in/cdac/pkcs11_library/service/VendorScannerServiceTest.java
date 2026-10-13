package in.cdac.pkcs11_library.service;

import in.cdac.pkcs11_library.model.Vendor;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class VendorScannerServiceTest {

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
