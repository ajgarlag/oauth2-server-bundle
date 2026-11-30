<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\Tests\Fixtures\EventListener;

use League\Bundle\OAuth2ServerBundle\Event\AuthorizationRequestResolveEvent;
use League\Bundle\OAuth2ServerBundle\OAuth2Events;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

class ConfigurableAuthorizationRequestResolveListener
{
    /** @use ConfigurableListenerTrait<AuthorizationRequestResolveEvent> */
    use ConfigurableListenerTrait;

    #[AsEventListener(event: OAuth2Events::AUTHORIZATION_REQUEST_RESOLVE, priority: 0)]
    public function __invoke(AuthorizationRequestResolveEvent $event): void
    {
        $this->callListenersWithPriority($event, 0);
    }

    #[AsEventListener(event: OAuth2Events::AUTHORIZATION_REQUEST_RESOLVE, priority: 100)]
    public function onEventWithPriority100(AuthorizationRequestResolveEvent $event): void
    {
        $this->callListenersWithPriority($event, 100);
    }

    #[AsEventListener(event: OAuth2Events::AUTHORIZATION_REQUEST_RESOLVE, priority: 200)]
    public function onEventWithPriority200(AuthorizationRequestResolveEvent $event): void
    {
        $this->callListenersWithPriority($event, 200);
    }
}
