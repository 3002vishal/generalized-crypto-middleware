package in.cdac.pkcs11_library.config;

import in.cdac.pkcs11_library.service.TokenPdfSigningService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsUtils;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import org.springframework.web.filter.CorsFilter;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@Configuration
@EnableScheduling
public class TokenSigningWebConfiguration {
    @Bean
    public FilterRegistrationBean<CorsFilter> tokenSigningCors(
            @Value("${bridge.allowed-origins:http://localhost:3000,http://127.0.0.1:3000,http://localhost:5000,http://127.0.0.1:5000}") String origins) {
        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOrigins(allowedOrigins(origins));
        config.setAllowedMethods(List.of("GET", "POST", "DELETE", "OPTIONS"));
        config.setAllowedHeaders(List.of("Content-Type", "X-Bridge-Request", "X-Bridge-Session"));
        config.setExposedHeaders(List.of("Content-Disposition"));
        config.setMaxAge(600L);
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/api/token-signing/**", config);
        FilterRegistrationBean<CorsFilter> registration = new FilterRegistrationBean<>(new CorsFilter(source));
        registration.addUrlPatterns("/api/token-signing/*");
        registration.setOrder(-110);
        return registration;
    }

    @Bean
    public FilterRegistrationBean<OncePerRequestFilter> tokenSigningRequestGuard(
            @Value("${bridge.allowed-origins:http://localhost:3000,http://127.0.0.1:3000,http://localhost:5000,http://127.0.0.1:5000}") String origins,
            TokenPdfSigningService signingService) {
        Set<String> allowed = Set.copyOf(allowedOrigins(origins));
        OncePerRequestFilter filter = new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                    throws ServletException, IOException {
                String path = request.getRequestURI().substring(request.getContextPath().length());
                if ("/bridge/identity".equals(path)) {
                    // This public local identity contains no token, credential, or document data.
                    // It deliberately grants no CORS access; browser signing still uses guarded health.
                    if (!isLoopbackHost(request.getServerName())) {
                        reject(response, 403, "The bridge identity is available only through a loopback hostname.");
                        return;
                    }
                    response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
                    response.setHeader("X-Content-Type-Options", "nosniff");
                    chain.doFilter(request, response);
                } else if (path.startsWith("/api/token-signing/")) {
                    // Require the exact website origin and a custom, preflighted header. CORS alone
                    // does not authenticate a request. The login additionally creates a secret job ID.
                    String origin = request.getHeader(HttpHeaders.ORIGIN);
                    if (!isLoopbackHost(request.getServerName()) || origin == null || !allowed.contains(origin)
                            || (!CorsUtils.isPreFlightRequest(request) && !"token-signing".equals(request.getHeader("X-Bridge-Request")))) {
                        reject(response, 403, "This website is not authorized to use the local token bridge.");
                        return;
                    }
                    response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
                    response.setHeader("X-Content-Type-Options", "nosniff");
                    chain.doFilter(request, response);
                } else if (path.startsWith("/api/") || "/tokens".equals(path)) {
                    // Legacy enrollment/login/logout and discovery must not operate on a token
                    // while a PDF job owns it. The monitor also prevents a login/signing race.
                    synchronized (signingService) {
                        if (signingService.hasActiveSession()) {
                            reject(response, 409, "Finish or cancel the PDF signing operation before using another token operation.");
                            return;
                        }
                        chain.doFilter(request, response);
                    }
                } else {
                    chain.doFilter(request, response);
                }
            }
        };
        FilterRegistrationBean<OncePerRequestFilter> registration = new FilterRegistrationBean<>(filter);
        registration.setOrder(-100);
        registration.addUrlPatterns("/*");
        return registration;
    }

    private static List<String> allowedOrigins(String value) {
        List<String> origins = Arrays.stream(value.split(",")).map(String::trim).filter(s -> !s.isEmpty()).distinct().collect(Collectors.toList());
        if (origins.isEmpty() || origins.stream().anyMatch(s -> s.contains("*"))) {
            throw new IllegalArgumentException("bridge.allowed-origins must contain exact website origins without wildcards.");
        }
        return origins;
    }

    private static boolean isLoopbackHost(String host) {
        return "localhost".equalsIgnoreCase(host) || "127.0.0.1".equals(host)
                || "::1".equals(host) || "[::1]".equals(host);
    }

    private static void reject(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setContentType("application/json");
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        response.getWriter().write("{\"error\":\"" + message + "\"}");
    }
}
