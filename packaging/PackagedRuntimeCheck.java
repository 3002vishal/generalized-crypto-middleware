import java.net.http.HttpClient;
import java.security.Security;
import java.security.Signature;

/** Build-time smoke check, run with the bundled runtime without starting a GUI or accessing hardware. */
public final class PackagedRuntimeCheck {
    public static void main(String[] args) throws Exception {
        for (String provider : new String[] {"SunPKCS11", "SunEC", "SunRsaSign"}) {
            if (Security.getProvider(provider) == null) throw new IllegalStateException("Missing provider: " + provider);
        }
        Class.forName("javax.swing.JFrame");
        Class.forName("javax.naming.ldap.LdapName");
        Class.forName("java.sql.Connection");
        HttpClient.newBuilder().build();
        Signature.getInstance("SHA256withRSA");
        Signature.getInstance("SHA256withECDSA");
        System.out.println("Bundled runtime verified: desktop, HTTP, RSA, EC, and SunPKCS11 available; no token accessed.");
    }
}
