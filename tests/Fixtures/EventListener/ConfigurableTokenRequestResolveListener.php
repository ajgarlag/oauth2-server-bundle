<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\Tests\Fixtures\EventListener;

use League\Bundle\OAuth2ServerBundle\Event\TokenRequestResolveEvent;
use League\Bundle\OAuth2ServerBundle\OAuth2Events;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

class ConfigurableTokenRequestResolveListener
{
    /** @use ConfigurableListenerTrait<TokenRequestResolveEvent> */
    use ConfigurableListenerTrait;

    #[AsEventListener(event: OAuth2Events::TOKEN_REQUEST_RESOLVE, priority: 0)]
    public function __invoke(TokenRequestResolveEvent $event): void
    {
        $this->callListenersWithPriority($event, 0);
    }

    #[AsEventListener(event: OAuth2Events::TOKEN_REQUEST_RESOLVE, priority: -100)]
    public function onEventWithPriorityMinus100(TokenRequestResolveEvent $event): void
    {
        $this->callListenersWithPriority($event, -100);
    }
}
