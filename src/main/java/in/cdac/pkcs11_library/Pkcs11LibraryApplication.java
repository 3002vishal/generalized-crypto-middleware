package in.cdac.pkcs11_library;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import in.cdac.pkcs11_library.desktop.BridgeDesktopApplication;

import java.util.Arrays;

@SpringBootApplication
public class Pkcs11LibraryApplication {

	public static void main(String[] args) {
		if (Arrays.asList(args).contains("--desktop")) {
			BridgeDesktopApplication.launch(args);
			return;
		}
		SpringApplication.run(Pkcs11LibraryApplication.class, args);
	}

}
