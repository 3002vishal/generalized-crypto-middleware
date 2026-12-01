 package in.cdac.pkcs11_library.service;

import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;

import java.io.IOException;
import java.util.regex.Pattern;

final class CsrExtensions {

    private static final Pattern EMAIL =
            Pattern.compile("[^\\s@\\p{Cntrl}]+@[^\\s@\\p{Cntrl}]+");

    private CsrExtensions() {
    }

    static Extensions forEmail(String email) throws IOException {
        if (email == null || email.isBlank()) {
            return null;
        }

        String address = email.trim();
        if (!EMAIL.matcher(address).matches()
                || !address.chars().allMatch(character -> character <= 0x7f)) {
            throw new IllegalArgumentException(
                    "Email must be an ASCII address in user@example.com form.");
        }

        ExtensionsGenerator extensions = new ExtensionsGenerator();
        extensions.addExtension(
                Extension.subjectAlternativeName,
                false,
                new GeneralNames(new GeneralName(GeneralName.rfc822Name, address))
        );
        return extensions.generate();
    }
}
