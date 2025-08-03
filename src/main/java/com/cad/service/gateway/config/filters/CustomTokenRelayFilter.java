package com.cad.service.gateway.config.filters;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.NonNull;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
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
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

@Slf4j
@Order(Ordered.HIGHEST_PRECEDENCE)
@RequiredArgsConstructor
//@Component
public class CustomTokenRelayFilter implements WebFilter {
    private final ReactiveOAuth2AuthorizedClientManager authorizedClientManager;
    private final ReactiveOAuth2AuthorizedClientService authorizedClientService;
    private final ObjectMapper objectMapper;

    @Override
    public @NonNull Mono<Void> filter(@NonNull ServerWebExchange exchange, @NonNull WebFilterChain chain) {
        String clientRegistrationId = determineClientRegistrationId(exchange);

        if (clientRegistrationId == null) {
            log.info("No clientRegistrationId determined for path: {}", exchange.getRequest().getPath().value());

            return chain.filter(exchange); // Ou rejeter la requête
        }
        var oAuth2AuthorizeRequest = OAuth2AuthorizeRequest
                .withClientRegistrationId(clientRegistrationId)
                .principal("private_key_jwt")
                .attribute(ServerWebExchange.class.getName(), exchange)
                .build();

        // 1. Tenter de charger le client autorisé existant
        return authorizedClientService.loadAuthorizedClient(clientRegistrationId, oAuth2AuthorizeRequest.getPrincipal().getName())
                .flatMap(authorizedClient -> {
                    // Vérifier si le token existe et n'est pas expiré
                    if (authorizedClient != null && isExpiredToken(authorizedClient)) {
                        log.info("Using cached access token for client: {}", clientRegistrationId);
                        return Mono.just(authorizedClient);
                    } else {
                        log.info("Cached token for client {} is expired or not found. Requesting a new one.", clientRegistrationId);
                        // Le token est expiré ou n'existe pas, demander un nouveau
                        return requestAndSaveNewToken(oAuth2AuthorizeRequest);
                    }
                })
                .switchIfEmpty(Mono.defer(() -> {
                    // Aucun client autorisé trouvé du tout, demander un nouveau
                    log.info("No authorized client found in cache for client: {}. Requesting a new one.", clientRegistrationId);
                    return requestAndSaveNewToken(oAuth2AuthorizeRequest);
                }))
                .flatMap(finalAuthorizedClient -> {
                    // Si nous arrivons ici, nous avons un client autorisé (neuf ou du cache)
                    String accessToken = finalAuthorizedClient.getAccessToken().getTokenValue();
                    log.info("Propagating access token for client {}. Token starts with: {}", clientRegistrationId, accessToken.substring(0, Math.min(accessToken.length(), 10)));

                    ServerWebExchange mutatedExchange = exchange.mutate()
                            .request(applyAuthentification(accessToken))
                            .build();
                    return chain.filter(mutatedExchange);
                })
                .onErrorResume(ex -> {
                    log.error("Failed to get or propagate access token for client {}: {}", clientRegistrationId, ex.getMessage(), ex);
                    // Renvoyer un 503 SERVICE_UNAVAILABLE si le problème vient de Keycloak ou de la Gateway
                    return handleErrorResponse(exchange, HttpStatus.SERVICE_UNAVAILABLE,
                            "Failed to obtain or refresh service access token. Please try again later.", "TOKEN_ACQUISITION_FAILED");
                });
    }

    /**
     * Demande un nouveau token à l'Authorization Server et le sauvegarde.
     */
    private Mono<OAuth2AuthorizedClient> requestAndSaveNewToken(OAuth2AuthorizeRequest oauth2AuthorizeRequest) {
        log.info("Requesting new access token for client: {}", oauth2AuthorizeRequest.getClientRegistrationId());

        return authorizedClientManager.authorize(oauth2AuthorizeRequest)
                .flatMap(newlyAuthorizedClient -> {
                    if (newlyAuthorizedClient != null && newlyAuthorizedClient.getAccessToken() != null) {
                        log.info("Successfully obtained a new access token for client: {}. Saving it.", newlyAuthorizedClient.getClientRegistration().getClientId());
                        log.info("Token : {}", newlyAuthorizedClient.getAccessToken().getTokenValue());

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

    private boolean isExpiredToken(OAuth2AuthorizedClient oauth2AuthorizedClient) {
        return Optional.of(oauth2AuthorizedClient)
                .map(OAuth2AuthorizedClient::getAccessToken)
                .map(OAuth2AccessToken::getExpiresAt)
                .map(expiredAt -> expiredAt.isAfter(Instant.now()))
                .orElse(false);
    }

    private Consumer<ServerHttpRequest.Builder> applyAuthentification(String token) {
        return builder -> builder.header("Authorization", "Bearer " + token);
    }

    private String determineClientRegistrationId(ServerWebExchange exchange) {
        // Implémentez votre logique ici (ex: lire un en-tête, un path variable, etc.)
        if (exchange.getRequest().getPath().value().startsWith("/posts")) {
            return "keycloak-service-client";
        } else if (exchange.getRequest().getPath().value().startsWith("/todos")) {
            return "keycloak-todo-service-client";
        }  else if (exchange.getRequest().getPath().value().startsWith("/books")) {
            return "keycloak-books-service-client";
        }
        return null;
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
}