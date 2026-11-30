<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\Tests\Fixtures\EventListener;

use League\OAuth2\Server\RequestEvent;
use League\OAuth2\Server\RequestRefreshTokenEvent;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

class ConfigurableRefreshTokenIssuedListener
{
    /** @use ConfigurableListenerTrait<RequestRefreshTokenEvent> */
    use ConfigurableListenerTrait;

    #[AsEventListener(event: RequestEvent::REFRESH_TOKEN_ISSUED, priority: 0)]
    public function __invoke(RequestRefreshTokenEvent $event): void
    {
        $this->callListenersWithPriority($event, 0);
    }
}
