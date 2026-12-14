package in.cdac.pkcs11_library.config;

import com.fasterxml.jackson.core.StreamReadConstraints;
import org.springframework.boot.autoconfigure.jackson.Jackson2ObjectMapperBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Jackson refuses a single JSON text value longer than 20 million characters by
 * default. A mail with large attachments is longer than that, so the limit is raised.
 */
@Configuration
public class JacksonLimitsConfig {

    @Bean
    public Jackson2ObjectMapperBuilderCustomizer largeMailLimits() {
        return builder -> builder.postConfigurer(mapper ->
                mapper.getFactory().setStreamReadConstraints(
                        StreamReadConstraints.builder()
                                .maxStringLength(40_000_000)
                                .build()));
    }
}