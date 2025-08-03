package com.cad.service.gateway.config;

import com.cad.service.gateway.model.proxy.PKIStoreSettings;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.client.AuthorizedClientServiceReactiveOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.ReactiveOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.ReactiveOAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.endpoint.*;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ReactiveClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.server.ServerOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.server.WebSessionServerOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;

import java.io.IOException;
import java.io.InputStream;
import java.security.*;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.function.Function;

@Configuration
public class ManualClientRegistrationConfig {
    @Bean
    JWK signingJwk(PKIStoreSettings clientJwkKeyStoreSettings) throws KeyStoreException, IOException, CertificateException, NoSuchAlgorithmException, UnrecoverableKeyException {
        var keyStore = KeyStore.getInstance(clientJwkKeyStoreSettings.getKeyType());

        try (InputStream inputStream = clientJwkKeyStoreSettings.getKeyStore().getInputStream()) {
            keyStore.load(inputStream, clientJwkKeyStoreSettings.getKeyStorePassword().toCharArray());
        }

        // 2. Récupérer la clé privée et le certificat depuis le KeyStore
        PrivateKey privateKey = (PrivateKey) keyStore.getKey(clientJwkKeyStoreSettings.getKeyAlias(), clientJwkKeyStoreSettings.getKeyPassword().toCharArray());
        Certificate certificate = keyStore.getCertificate(clientJwkKeyStoreSettings.getKeyAlias());
        PublicKey publicKey = certificate.getPublicKey();


        // 3. Vérifier que ce sont bien des clés RSA
        if (!(publicKey instanceof RSAPublicKey rsaPublicKey) || !(privateKey instanceof RSAPrivateKey rsaPrivateKey)) {
            throw new IllegalStateException("The key in the keystore must be an RSA public/private key pair for JWT signing.");
        }

        return new RSAKey.Builder(rsaPublicKey)
                .privateKey(rsaPrivateKey)
                //.keyID("u-rtuGueRsK23xmMU47lCJAyxKsRlDfYD_b5A_rqSkc")
                .build();
    }

    @Bean
    Function<ClientRegistration, JWK> jwkResolver(JWK signingJwk) {
        return (clientRegistration) -> {
            if (clientRegistration.getClientAuthenticationMethod().equals(ClientAuthenticationMethod.PRIVATE_KEY_JWT)) {
               return signingJwk;
            }
            return null;
        };
    }

    @Bean
    RestClientClientCredentialsTokenResponseClient oauth2AccessTokenResponseClient(
            Function<ClientRegistration, JWK> jwkResolver) {

        var tokenResponseClient = new RestClientClientCredentialsTokenResponseClient();

        tokenResponseClient.addParametersConverter(new NimbusJwtClientAuthenticationParametersConverter<>(jwkResolver));

        return tokenResponseClient;
    }

    @Bean
    ReactiveOAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest> oauth2AccessTokenResponseWebClient(
            Function<ClientRegistration, JWK> jwkResolver) {

        var tokenResponseClient = new WebClientReactiveClientCredentialsTokenResponseClient();

        tokenResponseClient.addParametersConverter(new NimbusJwtClientAuthenticationParametersConverter<>(jwkResolver));

        return tokenResponseClient;
    }

    //@Bean
    public ServerOAuth2AuthorizedClientRepository authorizedClientRepository() {
        return new WebSessionServerOAuth2AuthorizedClientRepository();
    }

    //@Bean
    public ReactiveOAuth2AuthorizedClientManager authorizedClientManager(
            ReactiveClientRegistrationRepository clientRegistrationRepository,
            ReactiveOAuth2AuthorizedClientService authorizedClientService) {

        // Utilisez AuthorizedClientServiceReactiveOAuth2AuthorizedClientManager
        // C'est l'implémentation typique pour les flux où il n'y a pas d'utilisateur connecté (comme Client Credentials)
        // car il ne dépend pas d'un OAuth2AuthorizedClientService (pour gérer les sessions utilisateur).
        AuthorizedClientServiceReactiveOAuth2AuthorizedClientManager manager =
                new AuthorizedClientServiceReactiveOAuth2AuthorizedClientManager(
                        clientRegistrationRepository, authorizedClientService);

        // Optional: Si vous avez besoin de personnaliser le fournisseur de client (Provider)
        // pour le grant type spécifique (comme JWT Bearer Grant si vous l'utilisez,
        // ou des customisations pour Client Credentials).
        // Pour private_key_jwt + client_credentials, la configuration via YAML
        // est généralement suffisante et le manager gérera cela.

        return manager;
    }
}