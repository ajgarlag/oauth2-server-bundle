<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\Tests\Fixtures\EventListener;

use League\OAuth2\Server\RequestAccessTokenEvent;
use League\OAuth2\Server\RequestEvent;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

class ConfigurableAccessTokenIssuedListener
{
    /** @use ConfigurableListenerTrait<RequestAccessTokenEvent> */
    use ConfigurableListenerTrait;

    #[AsEventListener(event: RequestEvent::ACCESS_TOKEN_ISSUED, priority: 0)]
    public function __invoke(RequestAccessTokenEvent $event): void
    {
        $this->callListenersWithPriority($event, 0);
    }
}
