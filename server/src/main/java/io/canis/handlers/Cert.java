package io.canis.handlers;

import java.security.cert.X509Certificate;
import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSocket;
import javax.security.auth.x500.X500Principal;

public class Cert {

    public static String extractClientCn(SSLSocket socket) throws SSLPeerUnverifiedException, InvalidNameException {
        X509Certificate[] certs = (X509Certificate[]) socket.getSession().getPeerCertificates();
        X500Principal principal = certs[0].getSubjectX500Principal();

        // extract just CN value (e.g "app-a" of "CN=app-a")
        LdapName ldapDN = new LdapName(principal.getName());
        for (Rdn rdn : ldapDN.getRdns()) {
            if ("CN".equalsIgnoreCase(rdn.getType())) {
                return rdn.getValue().toString();
            }
        }
        throw new IllegalArgumentException("Certificate CN not found");
    }
}
