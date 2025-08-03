package com.cad.service.gateway.config.filters;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.validation.constraints.NotEmpty;
import lombok.extern.slf4j.Slf4j;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.cloud.gateway.filter.factory.AbstractGatewayFilterFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.ReactiveOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.ReactiveOAuth2AuthorizedClientService;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.util.function.Consumer;
import java.util.function.Predicate;

@Slf4j
@Component
public class SecurityTokenRelayGatewayFilterFactory extends AbstractGatewayFilterFactory<SecurityTokenRelayGatewayFilterFactory.Config> {
    private final ReactiveOAuth2AuthorizedClientManager authorizedClientManager;
    private final ReactiveOAuth2AuthorizedClientService authorizedClientService;
    private final ObjectMapper objectMapper;

    public SecurityTokenRelayGatewayFilterFactory(ReactiveOAuth2AuthorizedClientManager authorizedClientManage,
                                                  ReactiveOAuth2AuthorizedClientService authorizedClientService,
                                                  ObjectMapper objectMapper) {
        super(Config.class);

        this.authorizedClientManager = authorizedClientManage;
        this.authorizedClientService = authorizedClientService;
        this.objectMapper = objectMapper;
    }

    @Override
    public GatewayFilter apply(Config config) {
        return ((exchange, chain) -> {
            log.info("In Security TokenRelay Filter : {} - {} *****************************************", config.clientRegistrationId(), config.principal());

            // 1. Tenter de charger le client autorisé existant
            return authorizedClientService.loadAuthorizedClient(config.clientRegistrationId(), config.principal())
                    .filter(Predicate.not(this::isExpiredToken))
                    .switchIfEmpty(Mono.defer(() -> {
                        // Aucun client autorisé trouvé du tout, demander un nouveau
                        log.info("No authorized client found in cache or token expired for client: {}. Requesting a new one.", config.clientRegistrationId());

                        return buildOAuth2AuthorizeRequest(exchange, config)
                                .flatMap(this::requestAndSaveNewToken);
                    }))
                    .flatMap(finalAuthorizedClient -> chain.filter(forwardAuthHeader(exchange, finalAuthorizedClient)))
                    .onErrorResume(ex -> {
                        log.error("Failed to get or propagate access token for client {}: {}", config.clientRegistrationId(), ex.getMessage(), ex);
                        // Renvoyer un 503 SERVICE_UNAVAILABLE si le problème vient de Keycloak ou de la Gateway
                        return handleErrorResponse(exchange, HttpStatus.SERVICE_UNAVAILABLE,
                                "Failed to obtain or refresh service access token. Please try again later.", "TOKEN_ACQUISITION_FAILED");
                    });
        });
    }

    @Override
    public List<String> shortcutFieldOrder() {
        return List.of("clientRegistrationId", "principal");
    }

    private Mono<OAuth2AuthorizeRequest> buildOAuth2AuthorizeRequest(ServerWebExchange exchange, Config config) {
        return  Mono.just(config.clientRegistrationId())
                .map(OAuth2AuthorizeRequest::withClientRegistrationId)
                .map(builder -> builder.principal(config.principal()))
                .map(builder -> builder.attribute(ServerWebExchange.class.getName(), exchange).build());
    }

    private ServerWebExchange forwardAuthHeader(ServerWebExchange exchange, OAuth2AuthorizedClient oauth2AuthorizedClient) {
        // Si nous arrivons ici, nous avons un client autorisé (neuf ou du cache)
        var accessToken = oauth2AuthorizedClient.getAccessToken().getTokenValue();
        var clientRegistrationId = oauth2AuthorizedClient.getClientRegistration().getClientId();

        log.info("Propagating access token for client {}. Token starts with: {}", clientRegistrationId, accessToken.substring(0, Math.min(accessToken.length(), 10)));

        return exchange.mutate()
                .request(applyAuthentification(accessToken))
                .build();
    }

    private boolean isExpiredToken(OAuth2AuthorizedClient oauth2AuthorizedClient) {
        var tokenExpired= Optional.ofNullable(oauth2AuthorizedClient)
                .map(OAuth2AuthorizedClient::getAccessToken)
                .map(OAuth2AccessToken::getExpiresAt)
                .map(expiredAt -> expiredAt.minus(5, ChronoUnit.SECONDS))
                .map(expiredAt -> !expiredAt.isAfter(Instant.now()))
                .orElse(true);

        if(tokenExpired) {
            log.info("Cached token for client {} is expired or not found. Requesting a new one.", "config.clientRegistrationId()");
        } else {
            log.info("Using cached access token for client: {}", "config.clientRegistrationId()");
        }
        return tokenExpired;
    }

    /**
     * Demande un nouveau token à l'Authorization Server et le sauvegarde.
     */
    private Mono<OAuth2AuthorizedClient> requestAndSaveNewToken(OAuth2AuthorizeRequest oauth2AuthorizeRequest) {
        log.info("Requesting new access token for client: {} - {}", oauth2AuthorizeRequest.getClientRegistrationId(), oauth2AuthorizeRequest.getPrincipal().getPrincipal());

        return authorizedClientManager.authorize(oauth2AuthorizeRequest)
            .flatMap(newlyAuthorizedClient -> {
                if (newlyAuthorizedClient != null && newlyAuthorizedClient.getAccessToken() != null) {
                    log.info("Successfully obtained a new access token for client: {}. Saving it.", newlyAuthorizedClient.getClientRegistration().getClientId());
                    log.info("Token - {} : {}", oauth2AuthorizeRequest.getClientRegistrationId(), newlyAuthorizedClient.getAccessToken().getTokenValue());

                    // Sauvegarder le nouveau client autorisé
                    return authorizedClientService.saveAuthorizedClient(
                                    newlyAuthorizedClient,
                                    oauth2AuthorizeRequest.getPrincipal())
                            .thenReturn(newlyAuthorizedClient); // Retourner le client après sauvegarde
                }
                log.warn("New authorized client or access token is null for client: {}", oauth2AuthorizeRequest.getClientRegistrationId());

                return Mono.empty(); // Aucun token obtenu, renvoyer un Mono vide
            });
    }

    private Consumer<ServerHttpRequest.Builder> applyAuthentification(String token) {
        return builder -> builder.header("Authorization", "Bearer " + token);
    }

    private Mono<Void> handleErrorResponse(ServerWebExchange exchange, HttpStatus status, String message, String errorCode) {
        exchange.getResponse().setStatusCode(status);
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);

        // Ajouter un en-tête WWW-Authenticate si c'est un échec d'authentification ou d'autorisation
        if (status == HttpStatus.UNAUTHORIZED || status == HttpStatus.FORBIDDEN) {
            exchange.getResponse().getHeaders().add("WWW-Authenticate", "Bearer realm=\"token_required\", error=\"invalid_token\"");
        } else if (status == HttpStatus.SERVICE_UNAVAILABLE || status == HttpStatus.INTERNAL_SERVER_ERROR) {
            // Pour les erreurs 5xx, on peut indiquer un problème avec le service de token si pertinent
            exchange.getResponse().getHeaders().add("WWW-Authenticate", "Bearer realm=\"token_service_unavailable\", error=\"server_error\"");
        }

        Map<String, Object> errorBody = new LinkedHashMap<>();
        errorBody.put("timestamp", Instant.now().toString());
        errorBody.put("status", status.value());
        errorBody.put("error", status.getReasonPhrase());
        errorBody.put("message", message);
        errorBody.put("path", exchange.getRequest().getPath().value());
        errorBody.put("code", errorCode); // Code d'erreur interne pour faciliter le débogage

        return exchange.getResponse().writeWith(
            Mono.fromCallable(() -> {
                try {
                    return exchange.getResponse()
                            .bufferFactory()
                            .wrap(objectMapper.writeValueAsBytes(errorBody));
                } catch (Exception e) {
                    log.error("Error writing error response: {}", e.getMessage(), e);
                    return exchange.getResponse().bufferFactory().wrap("{\"error\":\"Internal server error\"}".getBytes());
                }
            })
        ).then();
    }


    public record Config(@NotEmpty String clientRegistrationId,
                         String principal) {

        public Config {
            principal = Optional.ofNullable(principal)
                .filter(Predicate.not(String::isBlank))
                .orElse("private_key_jwt");
        }
    }
}
