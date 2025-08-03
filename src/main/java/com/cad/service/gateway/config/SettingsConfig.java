package com.cad.service.gateway.config;

import com.cad.service.gateway.model.proxy.PKIStoreSettings;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class SettingsConfig {

    @Bean
    @ConfigurationProperties(prefix = "client.jwt")
    PKIStoreSettings clientJwkKeyStoreSettings() {
        return new PKIStoreSettings();
    }
}
