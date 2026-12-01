package in.cdac.pkcs11_library.service;

import in.cdac.pkcs11_library.dto.CSRResponse;

import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.springframework.stereotype.Service;

import java.io.StringWriter;
import java.security.KeyPair;

@Service
public class CSRService {

    private final KeyPairService keyPairService;

    public CSRService(KeyPairService keyPairService) {
        this.keyPairService = keyPairService;
    }

    public CSRResponse generateCSR(
            String alias,
            String commonName,
            String organization,
            String organizationalUnit,
            String locality,
            String state,
            String country,
            String email) throws Exception {

        Extensions requestedExtensions = CsrExtensions.forEmail(email);

        // =====================================================
        // 1. Generate NEW key pair on crypto token
        // =====================================================

        KeyPair keyPair =
                keyPairService.generateKeyPair(alias);


        // =====================================================
        // 2. Build Subject DN
        // =====================================================

        String dn = String.format(
                "CN=%s,O=%s,OU=%s,L=%s,ST=%s,C=%s",
                commonName,
                organization,
                organizationalUnit,
                locality,
                state,
                country
        );

        X500Name subject = new X500Name(dn);


        // =====================================================
        // 3. Create CSR builder using PUBLIC key
        // =====================================================

        PKCS10CertificationRequestBuilder csrBuilder =
                new JcaPKCS10CertificationRequestBuilder(
                        subject,
                        keyPair.getPublic()
                );

        // Request the email SAN in the certificate issued by the CA.
        if (requestedExtensions != null) {
            csrBuilder.addAttribute(
                    PKCSObjectIdentifiers.pkcs_9_at_extensionRequest,
                    requestedExtensions
            );
        }


        // =====================================================
        // 4. Create signer using TOKEN PRIVATE key
        // =====================================================

        ContentSigner signer =
                new JcaContentSignerBuilder("SHA256withRSA")
                        .build(keyPair.getPrivate());


        // =====================================================
        // 5. Generate CSR
        // =====================================================

        PKCS10CertificationRequest csr =
                csrBuilder.build(signer);


        // =====================================================
        // 6. Convert CSR to PEM
        // =====================================================

        StringWriter stringWriter =
                new StringWriter();

        try (JcaPEMWriter pemWriter =
                     new JcaPEMWriter(stringWriter)) {

            pemWriter.writeObject(csr);
        }

        String pemCSR =
                stringWriter.toString();


        // =====================================================
        // 7. Return alias + CSR
        // =====================================================

        System.out.println("--------------------------------");
        System.out.println("CSR Generated Successfully");
        System.out.println("Alias : " + alias);
        System.out.println("--------------------------------");

        return new CSRResponse(
                alias,
                pemCSR
        );
    }
}
