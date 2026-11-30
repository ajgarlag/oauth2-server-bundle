<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\Tests\Fixtures\EventListener;

use League\Bundle\OAuth2ServerBundle\Event\UserResolveEvent;
use League\Bundle\OAuth2ServerBundle\OAuth2Events;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

class ConfigurableUserResolveListener
{
    /** @use ConfigurableListenerTrait<UserResolveEvent> */
    use ConfigurableListenerTrait;

    #[AsEventListener(event: OAuth2Events::USER_RESOLVE, priority: 0)]
    public function __invoke(UserResolveEvent $event): void
    {
        $this->callListenersWithPriority($event, 0);
    }
}
