<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\Tests\Fixtures\EventListener;

/**
 * @template T of object
 */
trait ConfigurableListenerTrait
{
    /**
     * @var array<int, list<callable(object): void>>
     */
    private array $listeners = [];

    /**
     * @param callable(object): void $listener
     */
    public function addListener(callable $listener, int $priority = 0): self
    {
        $priorityListeners = $this->listeners[$priority] ?? [];
        $priorityListeners[] = $listener(...);
        $this->listeners[$priority] = $priorityListeners;

        return $this;
    }

    private function callListenersWithPriority(object $event, int $priority): void
    {
        foreach ($this->listeners[$priority] ?? [] as $listener) {
            $listener($event);
        }
    }
}
