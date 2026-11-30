<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\Tests\Fixtures\EventListener;

use League\Bundle\OAuth2ServerBundle\Event\AccessTokenExtraClaimsResolveEvent;
use League\Bundle\OAuth2ServerBundle\OAuth2Events;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

class ConfigurableAccessTokenExtraClaimsResolveListener
{
    /** @use ConfigurableListenerTrait<AccessTokenExtraClaimsResolveEvent> */
    use ConfigurableListenerTrait;

    #[AsEventListener(event: OAuth2Events::ACCESS_TOKEN_EXTRA_CLAIMS_RESOLVE, priority: 0)]
    public function __invoke(AccessTokenExtraClaimsResolveEvent $event): void
    {
        $this->callListenersWithPriority($event, 0);
    }
}
