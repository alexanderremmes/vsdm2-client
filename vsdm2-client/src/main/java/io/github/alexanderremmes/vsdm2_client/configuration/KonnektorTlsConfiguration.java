package io.github.alexanderremmes.vsdm2_client.configuration;

import io.github.alexanderremmes.vsdm2_client.configuration.helper.NoHostNameValidationWrappedTrustManager;
import io.github.alexanderremmes.vsdm2_client.configuration.helper.TrustAllTrustManager;
import io.quarkus.runtime.Startup;
import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyManagementException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.Security;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;
import java.util.Arrays;
import java.util.Optional;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;
import org.eclipse.microprofile.config.inject.ConfigProperty;

@Slf4j
@Startup
@ApplicationScoped
public class KonnektorTlsConfiguration {

  @ConfigProperty(name = "connector.secure.enable", defaultValue = "false")
  boolean sslIsEnabled;

  @ConfigProperty(name = "connector.secure.hostname-validation", defaultValue = "false")
  boolean hostnameValidationIsEnabled;

  @ConfigProperty(name = "connector.secure.keystore")
  Optional<String> keystorePath;

  @ConfigProperty(name = "connector.secure.keystore-password")
  Optional<String> keystorePassword;

  @ConfigProperty(name = "connector.secure.trust-all", defaultValue = "true")
  boolean trustAll;

  @ConfigProperty(name = "connector.secure.truststore")
  Optional<String> truststorePath;

  @ConfigProperty(name = "connector.secure.truststore-password")
  Optional<String> truststorePassword;

  @PostConstruct
  void registerBouncyCastle() {
    Security.insertProviderAt(new BouncyCastleProvider(), 1);
    Security.insertProviderAt(new BouncyCastleJsseProvider(), 2);
    log.info("Bouncy Castle registered as primary provider.");

    if (ECNamedCurveTable.getParameterSpec("brainpoolP256r1") != null) {
      log.info("BrainpoolP256r1 curve is available.");
    } else {
      log.info("BrainpoolP256r1 NOT found!");
    }
  }

  @Produces
  @Singleton
  @Named("konnektor")
  public SSLContext konnektorSslContext()
      throws NoSuchAlgorithmException,
          KeyStoreException,
          IOException,
          CertificateException,
          KeyManagementException,
          NoSuchProviderException,
          UnrecoverableKeyException {
    if (!sslIsEnabled || keystorePath.isEmpty()) {
      log.info("Konnektor TLS disabled — returning default SSLContext.");
      return SSLContext.getDefault();
    }

    System.setProperty(
        "jdk.tls.namedGroups",
        """
        x25519, secp256r1, secp384r1, secp521r1, x448, \
        ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192, \
        brainpoolP256r1, brainpoolP384r1, brainpoolP512r1""");

    final String ksPwd = keystorePassword.orElse("");
    KeyStore keyStore = KeyStore.getInstance("PKCS12", BouncyCastleProvider.PROVIDER_NAME);
    try (InputStream keyStoreStream = openKeyStoreStream(keystorePath.get())) {
      keyStore.load(keyStoreStream, ksPwd.toCharArray());
    }

    KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX");
    kmf.init(keyStore, ksPwd.toCharArray());

    TrustManager[] trustManagers = new TrustManager[] {new TrustAllTrustManager()};
    if (!trustAll) {
      final String tsPwd = truststorePassword.orElse("");
      KeyStore trustStore = KeyStore.getInstance("PKCS12", BouncyCastleProvider.PROVIDER_NAME);
      try (InputStream trustStoreStream = openKeyStoreStream(truststorePath.orElseThrow())) {
        trustStore.load(trustStoreStream, tsPwd.toCharArray());
      }

      TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX");
      tmf.init(trustStore);
      trustManagers = tmf.getTrustManagers();
      if (!hostnameValidationIsEnabled) {
        X509ExtendedTrustManager delegate =
            Arrays.stream(tmf.getTrustManagers())
                .filter(X509ExtendedTrustManager.class::isInstance)
                .map(X509ExtendedTrustManager.class::cast)
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("No X509ExtendedTrustManager"));

        trustManagers = new TrustManager[] {new NoHostNameValidationWrappedTrustManager(delegate)};
      }
    }
    SSLContext sslContext =
        SSLContext.getInstance("TLSv1.2", BouncyCastleJsseProvider.PROVIDER_NAME);
    sslContext.init(kmf.getKeyManagers(), trustManagers, null);
    return sslContext;
  }

  private InputStream openKeyStoreStream(String location) throws IOException {
    String resolved = location == null ? "" : location.trim();
    if (resolved.startsWith("classpath:")) {
      String resourcePath = resolved.substring("classpath:".length());
      InputStream stream = getClass().getClassLoader().getResourceAsStream(resourcePath);
      if (stream == null) {
        throw new IOException("Classpath resource not found: " + resourcePath);
      }
      return stream;
    }

    Path path = Path.of(resolved);
    if (Files.exists(path)) {
      return Files.newInputStream(path);
    }

    InputStream stream = getClass().getClassLoader().getResourceAsStream(resolved);
    if (stream == null) {
      throw new IOException("Keystore not found at path or classpath: " + resolved);
    }
    return stream;
  }
}
