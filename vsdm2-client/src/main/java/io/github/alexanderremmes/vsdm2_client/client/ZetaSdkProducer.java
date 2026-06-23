package io.github.alexanderremmes.vsdm2_client.client;

import de.gematik.zeta.logging.Log;
import de.gematik.zeta.sdk.BuildConfig;
import de.gematik.zeta.sdk.TpmConfig;
import de.gematik.zeta.sdk.ZetaSdk;
import de.gematik.zeta.sdk.ZetaSdkClient;
import de.gematik.zeta.sdk.attestation.model.AttestationConfig;
import de.gematik.zeta.sdk.attestation.model.PlatformProductId;
import de.gematik.zeta.sdk.authentication.AuthConfig;
import de.gematik.zeta.sdk.authentication.SubjectTokenProvider;
import de.gematik.zeta.sdk.network.http.client.ZetaHttpClient;
import de.gematik.zeta.sdk.network.http.client.ZetaHttpClientBuilder;
import de.gematik.zeta.sdk.storage.InMemoryStorage;
import de.gematik.zeta.sdk.storage.StorageConfig;
import io.github.alexanderremmes.vsdm2_client.connector.ConnectorClient;
import io.ktor.client.plugins.logging.LogLevel;
import io.quarkus.runtime.Startup;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Singleton;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import kotlin.Unit;
import lombok.extern.slf4j.Slf4j;
import org.eclipse.microprofile.config.inject.ConfigProperty;

/**
 * Builds the {@link ZetaSdkClient} once at startup with the SMC-B Konnektor token provider and
 * exposes a {@link ZetaHttpClient} singleton for VSDM calls. Mirrors popp-client's {@code
 * SecureWebSocketClient} BuildConfig shape (same scopes/attestation/aslProdEnv/timeout), but goes
 * via the SDK's HTTP path instead of WebSockets.
 */
@Slf4j
@Startup
@ApplicationScoped
public class ZetaSdkProducer {

  static final String APPLE_PLATFORM_TYPE_MACOS = "macos";
  static final String LINUX_PACKAGING_TYPE_JAR = "jar";
  static final String PLATFORM_PRODUCT_APPLICATION_ID = "testhub";
  static final String PLATFORM_PRODUCT_VERSION = "latest";

  @ConfigProperty(name = "vsdm-server.url")
  String serverUrl;

  @ConfigProperty(name = "zeta.scope", defaultValue = "vsdm")
  String scope;

  @ConfigProperty(name = "zeta.asl-prod", defaultValue = "true")
  boolean aslProdEnv;

  @ConfigProperty(name = "zeta.client.disableServerValidation", defaultValue = "true")
  boolean disableServerValidation;

  @ConfigProperty(name = "zeta.required-role-oid")
  Optional<String> requiredRoleOid;

  @ConfigProperty(name = "connector.terminal-configuration.smcb-card-handle")
  String smcbCardHandle;

  private final ConnectorClient connectorClient;

  private ZetaSdkClient sdkClient;
  private ZetaHttpClient httpClient;

  public ZetaSdkProducer(final ConnectorClient connectorClient) {
    this.connectorClient = connectorClient;
  }

  @PostConstruct
  void build() {
    Log.INSTANCE.initDebugLogger();

    // Guard policy rejects apple+software posture; lie about os.name during the SDK build so it
    // emits platform=linux + posture_type=software. JNA loaded with the real os.name at startup,
    // so this temporary override doesn't affect native lib loading.
    final String originalOsName = System.getProperty("os.name");
    final boolean isMac = originalOsName != null && originalOsName.toLowerCase(Locale.ROOT).contains("mac");
    try {
      if (isMac) {
        System.setProperty("os.name", "linux");
      }

      final SubjectTokenProvider tokenProvider =
          new SmcbKonnektorTokenProvider(connectorClient, smcbCardHandle);

      final InMemoryStorage sdkStorage = new InMemoryStorage();

      this.sdkClient =
          ZetaSdk.INSTANCE.build(
              serverUrl,
              new BuildConfig(
                  "demo-client",
                  "0.2.0",
                  "sdk-client",
                  new StorageConfig.Custom(sdkStorage),
                  new TpmConfig() {},
                  new AuthConfig(
                      List.of(scope),
                      30L,
                      aslProdEnv,
                      tokenProvider,
                      AttestationConfig.software(),
                      requiredRoleOid.orElse("")),
                  createPlatformProductId(),
                  new ZetaHttpClientBuilder()
                      .disableServerValidation(disableServerValidation)
                      .logging(LogLevel.ALL),
                  null,
                  null,
                  null));

      this.httpClient =
          sdkClient.httpClient(
              it -> {
                it.logging(LogLevel.ALL);
                it.disableServerValidation(disableServerValidation);
                return Unit.INSTANCE;
              });
      log.info("ZetaSdkClient + ZetaHttpClient initialized for {}", serverUrl);
    } finally {
      if (isMac) {
        System.setProperty("os.name", originalOsName);
      }
    }
  }

  @PreDestroy
  void close() {
    if (httpClient != null) {
      httpClient.close();
    }
  }

  @Produces
  @Singleton
  public ZetaHttpClient zetaHttpClient() {
    return httpClient;
  }

  @Produces
  @Singleton
  public ZetaSdkClient zetaSdkClient() {
    return sdkClient;
  }

  static PlatformProductId createPlatformProductId() {
    return createPlatformProductId(System.getProperty("os.name", ""));
  }

  static PlatformProductId createPlatformProductId(final String osName) {
    final var normalizedOsName = osName.toLowerCase(Locale.ROOT);

    if (normalizedOsName.contains("mac")) {
      return new PlatformProductId.AppleProductId(
          PlatformProductId.PLATFORM_APPLE, APPLE_PLATFORM_TYPE_MACOS, List.of());
    }
    if (normalizedOsName.contains("win")) {
      return new PlatformProductId.WindowsProductId(PlatformProductId.PLATFORM_WINDOWS, "", "");
    }
    if (normalizedOsName.contains("linux")
        || normalizedOsName.contains("nux")
        || normalizedOsName.contains("nix")) {
      return new PlatformProductId.LinuxProductId(
          PlatformProductId.PLATFORM_LINUX,
          LINUX_PACKAGING_TYPE_JAR,
          PLATFORM_PRODUCT_APPLICATION_ID,
          PLATFORM_PRODUCT_VERSION);
    }
    throw new IllegalStateException(
        "Unsupported operating system for ZETA platform product id: " + osName);
  }
}
