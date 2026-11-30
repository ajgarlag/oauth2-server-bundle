<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\Tests\Fixtures\EventListener;

use League\OAuth2\Server\RequestEvent;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

class ConfigurableClientAuthenticationFailedListener
{
    /** @use ConfigurableListenerTrait<RequestEvent> */
    use ConfigurableListenerTrait;

    #[AsEventListener(event: RequestEvent::CLIENT_AUTHENTICATION_FAILED, priority: 0)]
    public function __invoke(RequestEvent $event): void
    {
        $this->callListenersWithPriority($event, 0);
    }
}
