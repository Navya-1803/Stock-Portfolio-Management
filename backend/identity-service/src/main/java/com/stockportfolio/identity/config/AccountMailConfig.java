package com.stockportfolio.identity.config;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

@Configuration
@ConditionalOnProperty(
        prefix = "account-security.mail",
        name = "enabled",
        havingValue = "true"
)
public class AccountMailConfig {

    // Configure a separate thread pool for account security email delivery

    @Bean(name = "accountSecurityMailExecutor")
    public ThreadPoolTaskExecutor accountSecurityMailExecutor() {

        ThreadPoolTaskExecutor executor =
                new ThreadPoolTaskExecutor();

        executor.setCorePoolSize(2);

        executor.setMaxPoolSize(4);

        executor.setQueueCapacity(100);

        executor.setThreadNamePrefix("account-mail-");

        executor.setWaitForTasksToCompleteOnShutdown(true);

        executor.setAwaitTerminationSeconds(10);

        return executor;
    }
}