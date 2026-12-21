import javax.net.ssl.*;import java.net.URI;import java.security.KeyStore;import java.security.cert.*;import java.io.*;
public class Probe{public static void main(String[] a)throws Exception{
 KeyStore ks=KeyStore.getInstance("PKCS12");ks.load(null,null);
 try(InputStream in=new FileInputStream(a[0])){ks.setCertificateEntry("r",CertificateFactory.getInstance("X.509").generateCertificate(in));}
 System.out.println("root parsed: "+((X509Certificate)ks.getCertificate("r")).getSigAlgName());
 TrustManagerFactory t=TrustManagerFactory.getInstance("PKIX");t.init(ks);
 SSLContext c=SSLContext.getInstance("TLS");c.init(null,t.getTrustManagers(),null);
 var con=(HttpsURLConnection)URI.create(a[1]).toURL().openConnection();con.setSSLSocketFactory(c.getSocketFactory());
 System.out.println("OK "+con.getResponseCode());}}
