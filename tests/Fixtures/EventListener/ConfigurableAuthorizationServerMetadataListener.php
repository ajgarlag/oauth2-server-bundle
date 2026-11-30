<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\Tests\Fixtures\EventListener;

use League\Bundle\OAuth2ServerBundle\Event\AuthorizationServerMetadataEvent;
use League\Bundle\OAuth2ServerBundle\OAuth2Events;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

class ConfigurableAuthorizationServerMetadataListener
{
    /** @use ConfigurableListenerTrait<AuthorizationServerMetadataEvent> */
    use ConfigurableListenerTrait;

    #[AsEventListener(event: OAuth2Events::AUTHORIZATION_SERVER_METADATA, priority: 0)]
    public function __invoke(AuthorizationServerMetadataEvent $event): void
    {
        $this->callListenersWithPriority($event, 0);
    }
}
