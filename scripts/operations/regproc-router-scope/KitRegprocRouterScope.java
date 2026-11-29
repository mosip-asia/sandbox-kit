package io.mosip.registration.processor.core.config;

import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Isolate mutable routers created by the pinned native factory. */
@Configuration(proxyBeanMethods = false)
public class KitRegprocRouterScope {
    @Bean
    public static BeanFactoryPostProcessor kitRegprocRouterScopePostProcessor() {
        return factory -> {
            BeanDefinition router = factory.getBeanDefinition("getMosipRouter");
            if (!"getMosipRouter".equals(router.getFactoryMethodName())) {
                throw new IllegalStateException("Native registration router factory changed");
            }
            router.setScope(BeanDefinition.SCOPE_PROTOTYPE);
            System.out.println("Sandbox Kit router scope: getMosipRouter=prototype");
        };
    }
}
