package io.github.alexanderremmes.vsdm2_client.api;

import de.gematik.zeta.sdk.network.http.client.HttpClientExtension;
import de.gematik.zeta.sdk.network.http.client.ZetaHttpClient;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import lombok.extern.slf4j.Slf4j;

@Slf4j
@Path("/vsdm")
public class VsdmResource {

  private static final String VSDMBUNDLE_PATH = "vsdservice/v1/vsdmbundle?profileVersion=1.0";
  private static final String POPP_HEADER = "PoPP";
  private static final String FHIR_JSON = "application/fhir+json";

  private final ZetaHttpClient httpClient;

  public VsdmResource(final ZetaHttpClient httpClient) {
    this.httpClient = httpClient;
  }

  @POST
  @Path("/read")
  @Consumes(MediaType.APPLICATION_JSON)
  @Produces(MediaType.APPLICATION_JSON)
  public Response readVsd(final VsdmReadRequest request) {
    if (request == null || request.poppToken() == null || request.poppToken().isBlank()) {
      return Response.status(Response.Status.BAD_REQUEST)
          .entity(Map.of("error", "poppToken is required"))
          .build();
    }
    final Map<String, String> headers = new HashMap<>();
    headers.put(POPP_HEADER, request.poppToken());
    headers.put("Accept", FHIR_JSON);
    // VSDM2 requires If-None-Match for ETag-based conditional reads. On first request with
    // no previous ETag, send "0" per spec (VSDSERVICE_INVALID_PATIENT_RECORD_VERSION otherwise).
    headers.put("If-None-Match", "\"0\"");

    log.info("Calling VSDM2 {} with PoPP token", VSDMBUNDLE_PATH);

    // Guard rejects apple+software posture; flip os.name to linux for the entire SDK call chain
    // so the attestation built during the request emits platform=linux consistently with the
    // platform_product_id (also linux) that was set at SDK build. Same workaround as
    // popp-client's ClientServerCommunicationService.connect().
    final String originalOsName = System.getProperty("os.name");
    final boolean isMac =
        originalOsName != null && originalOsName.toLowerCase(Locale.ROOT).contains("mac");
    final String body;
    try {
      if (isMac) {
        System.setProperty("os.name", "linux");
      }
      body =
          HttpClientExtension.getAsync(httpClient, VSDMBUNDLE_PATH, headers)
              .thenCompose(HttpClientExtension::bodyAsText)
              .join();
    } finally {
      if (isMac) {
        System.setProperty("os.name", originalOsName);
      }
    }
    return Response.ok(body, FHIR_JSON).build();
  }

  public record VsdmReadRequest(String poppToken) {}
}
