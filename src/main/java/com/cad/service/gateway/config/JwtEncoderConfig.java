package com.cad.service.gateway.config;

import com.cad.service.gateway.model.proxy.PKIStoreSettings;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import java.io.IOException;
import java.io.InputStream;
import java.security.*;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

//@Configuration
public class JwtEncoderConfig {

    @Bean
    public JwtEncoder jwtEncoder(PKIStoreSettings clientJwkKeyStoreSettings) throws KeyStoreException, IOException, UnrecoverableKeyException, NoSuchAlgorithmException, CertificateException {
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

        var jwk=  new RSAKey.Builder(rsaPublicKey)
                .privateKey(rsaPrivateKey)
                .build();
        JWKSet jwkSet = new JWKSet(jwk);

        // 2. Création du JWKSource (requis par NimbusJwtEncoder)
        JWKSource<SecurityContext> jwkSource = (jwkSelector, context) -> jwkSelector.select(jwkSet);

        return new NimbusJwtEncoder(jwkSource);
    }
}