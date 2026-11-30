<?php

declare(strict_types=1);

namespace Symfony\Component\DependencyInjection\Loader\Configurator;

use League\Bundle\OAuth2ServerBundle\Tests\Fixtures\Controller\SecurityTestController;
use League\Bundle\OAuth2ServerBundle\Tests\Fixtures\EventListener\ConfigurableAccessTokenExtraClaimsResolveListener;
use League\Bundle\OAuth2ServerBundle\Tests\Fixtures\EventListener\ConfigurableAccessTokenIssuedListener;
use League\Bundle\OAuth2ServerBundle\Tests\Fixtures\EventListener\ConfigurableAuthorizationRequestResolveListener;
use League\Bundle\OAuth2ServerBundle\Tests\Fixtures\EventListener\ConfigurableAuthorizationServerMetadataListener;
use League\Bundle\OAuth2ServerBundle\Tests\Fixtures\EventListener\ConfigurableClientAuthenticationFailedListener;
use League\Bundle\OAuth2ServerBundle\Tests\Fixtures\EventListener\ConfigurableRefreshTokenIssuedListener;
use League\Bundle\OAuth2ServerBundle\Tests\Fixtures\EventListener\ConfigurableTokenRequestResolveListener;
use League\Bundle\OAuth2ServerBundle\Tests\Fixtures\EventListener\ConfigurableUserResolveListener;
use Psr\Log\NullLogger;

return static function (ContainerConfigurator $container): void {
    $container->services()
        ->set(SecurityTestController::class)
            ->autoconfigure()
            ->autowire()
        ->set('logger', NullLogger::class)

        ->set(ConfigurableAccessTokenExtraClaimsResolveListener::class)
            ->autoconfigure()
        ->set(ConfigurableAccessTokenIssuedListener::class)
            ->autoconfigure()
        ->set(ConfigurableAuthorizationRequestResolveListener::class)
            ->autoconfigure()
        ->set(ConfigurableAuthorizationServerMetadataListener::class)
            ->autoconfigure()
        ->set(ConfigurableClientAuthenticationFailedListener::class)
            ->autoconfigure()
        ->set(ConfigurableRefreshTokenIssuedListener::class)
            ->autoconfigure()
        ->set(ConfigurableTokenRequestResolveListener::class)
            ->autoconfigure()
        ->set(ConfigurableUserResolveListener::class)
            ->autoconfigure()
    ;
};
