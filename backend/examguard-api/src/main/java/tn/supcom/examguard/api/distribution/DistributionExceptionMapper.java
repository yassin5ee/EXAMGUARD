package tn.supcom.examguard.api.distribution;

import jakarta.json.Json;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.ExceptionMapper;
import jakarta.ws.rs.ext.Provider;

@Provider
public class DistributionExceptionMapper implements ExceptionMapper<DistributionException> {
    @Override
    public Response toResponse(DistributionException exception) {
        return Response.status(exception.status())
                .type(MediaType.APPLICATION_JSON_TYPE)
                .header("Cache-Control", "no-store")
                .entity(Json.createObjectBuilder()
                        .add("error", exception.code())
                        .add("message", exception.getMessage())
                        .build())
                .build();
    }
}
