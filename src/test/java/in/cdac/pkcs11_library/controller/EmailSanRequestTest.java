package in.cdac.pkcs11_library.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import in.cdac.pkcs11_library.dto.CSRResponse;
import in.cdac.pkcs11_library.service.CSRService;
import in.cdac.pkcs11_library.service.EnrollmentService;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.Map;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class EmailSanRequestTest {

    private static final String REQUEST = """
            {
              "alias": "my-certificate",
              "commonName": "Test User",
              "organization": "CDAC",
              "organizationalUnit": "IT",
              "locality": "Pune",
              "state": "Maharashtra",
              "country": "IN",
              "email": "user@example.com"
            }
            """;

    @Test
    void forwardsJsonEmailToCsrGeneration() throws Exception {
        CSRService service = mock(CSRService.class);
        when(service.generateCSR("my-certificate", "Test User", "CDAC", "IT",
                "Pune", "Maharashtra", "IN", "user@example.com"))
                .thenReturn(new CSRResponse("my-certificate", "test-csr"));
        MockMvc mvc = MockMvcBuilders.standaloneSetup(new CSRController(service)).build();

        mvc.perform(post("/api/csr/generate")
                        .contentType(MediaType.APPLICATION_JSON).content(REQUEST))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csr").value("test-csr"));
    }

    @Test
    void forwardsJsonEmailToEnrollment() throws Exception {
        EnrollmentService service = mock(EnrollmentService.class);
        when(service.enroll("my-certificate", "Test User", "CDAC", "IT",
                "Pune", "Maharashtra", "IN", "user@example.com", Map.of()))
                .thenReturn("test-certificate");
        MockMvc mvc = MockMvcBuilders.standaloneSetup(new EnrollmentController(service)).build();
        ObjectNode request = (ObjectNode) new ObjectMapper().readTree(REQUEST);
        request.putObject("serviceRoles");

        mvc.perform(post("/api/enrollment/enroll")
                        .contentType(MediaType.APPLICATION_JSON).content(request.toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.certificate").value("test-certificate"));
    }
}
