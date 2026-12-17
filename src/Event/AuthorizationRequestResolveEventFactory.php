<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\Event;

use League\Bundle\OAuth2ServerBundle\Converter\ScopeConverterInterface;
use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use Symfony\Bundle\SecurityBundle\Security;

final class AuthorizationRequestResolveEventFactory
{
    use AuthorizationRequestResolveEventFactoryTrait;

    public function __construct(ScopeConverterInterface $scopeConverter, ClientManagerInterface $clientManager, Security $security)
    {
        trigger_deprecation(
            'league/oauth2-server-bundle',
            '2.2',
            'Class "%s" is deprecated',
            self::class
        );

        $this->scopeConverter = $scopeConverter;
        $this->clientManager = $clientManager;
        $this->security = $security;
    }
}
