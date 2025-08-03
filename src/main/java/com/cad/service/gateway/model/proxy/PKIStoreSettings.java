package com.cad.service.gateway.model.proxy;

import lombok.Getter;
import lombok.Setter;
import org.springframework.core.io.Resource;

@Getter
@Setter
public class PKIStoreSettings {
    private Resource keyStore;
    private String keyType;
    private String keyStorePassword;
    private String keyAlias;
    private String keyPassword;
}
