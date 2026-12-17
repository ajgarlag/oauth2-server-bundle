<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\Controller;

use League\Bundle\OAuth2ServerBundle\Converter\ScopeConverterInterface;
use League\Bundle\OAuth2ServerBundle\Converter\UserConverterInterface;
use League\Bundle\OAuth2ServerBundle\Event\AuthorizationRequestResolveEvent;
use League\Bundle\OAuth2ServerBundle\Event\AuthorizationRequestResolveEventFactory;
use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use League\Bundle\OAuth2ServerBundle\Model\AbstractClient;
use League\Bundle\OAuth2ServerBundle\OAuth2Events;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ResponseFactoryInterface;
use Symfony\Bridge\PsrHttpMessage\HttpFoundationFactoryInterface;
use Symfony\Bridge\PsrHttpMessage\HttpMessageFactoryInterface;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;

final readonly class AuthorizationController
{
    public function __construct(
        private AuthorizationServer $server,
        private EventDispatcherInterface $eventDispatcher,
        private ?AuthorizationRequestResolveEventFactory $eventFactory,
        private UserConverterInterface $userConverter,
        private ClientManagerInterface $clientManager,
        private HttpMessageFactoryInterface $httpMessageFactory,
        private HttpFoundationFactoryInterface $httpFoundationFactory,
        private ResponseFactoryInterface $responseFactory,
        private ?ScopeConverterInterface $scopeConverter = null,
        private ?Security $security = null,
    ) {
    }

    public function indexAction(Request $request): Response
    {
        $serverRequest = $this->httpMessageFactory->createRequest($request);
        $serverResponse = $this->responseFactory->createResponse();

        try {
            $authRequest = $this->server->validateAuthorizationRequest($serverRequest);

            if ('plain' === $authRequest->getCodeChallengeMethod()) {
                /** @var AbstractClient $client */
                $client = $this->clientManager->find($authRequest->getClient()->getIdentifier());
                if (!$client->isPlainTextPkceAllowed()) {
                    throw OAuthServerException::invalidRequest('code_challenge_method', 'Plain code challenge method is not allowed for this client');
                }
            }

            if (null === $this->scopeConverter) {
                trigger_deprecation(
                    'league/oauth2-server-bundle',
                    '2.2',
                    'Passing null for the scope converter is deprecated.'
                );
            }

            if (null === $this->security) {
                trigger_deprecation(
                    'league/oauth2-server-bundle',
                    '2.2',
                    'Passing null for the security service is deprecated.'
                );
            }

            if (null === $this->eventFactory) {
                if (null === $this->scopeConverter || null === $this->security) {
                    throw new \RuntimeException('The scope converter and security services are required.');
                }
                $event = new AuthorizationRequestResolveEvent(
                    $authRequest,
                    $this->scopeConverter->toDomainArray(array_values($authRequest->getScopes())),
                    $this->clientManager->find($authRequest->getClient()->getIdentifier()) ?? throw new \RuntimeException(\sprintf('No client found for the given identifier \'%s\'.', $authRequest->getClient()->getIdentifier())),
                    $this->security->getUser()
                );
            } else {
                trigger_deprecation(
                    'league/oauth2-server-bundle',
                    '2.2',
                    'Using the event factory is deprecated, pass null to the constructor instead.'
                );
                $event = $this->eventFactory->fromAuthorizationRequest($authRequest);
            }

            $event = $this->eventDispatcher->dispatch($event, OAuth2Events::AUTHORIZATION_REQUEST_RESOLVE);

            if ($response = $event->getResponse()) {
                return $response;
            }

            $authRequest->setUser($this->userConverter->toLeague($event->getUser()));

            $authRequest->setAuthorizationApproved($event->getAuthorizationResolution());

            $response = $this->server->completeAuthorizationRequest($authRequest, $serverResponse);
        } catch (OAuthServerException $e) {
            $response = $e->generateHttpResponse($serverResponse, str_contains($e->getRedirectUri() ?? '', '#'));
        }

        return $this->httpFoundationFactory->createResponse($response);
    }
}
