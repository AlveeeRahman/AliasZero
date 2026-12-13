<?php

namespace AliasZero\Laravel;

use AliasZero\ContactEndpoint;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * An invokable controller for a contact form. It answers with the same JSON
 * as the other AliasZero handlers, so the same front end works with any.
 */
final class ContactController
{
    public function __construct(private readonly ContactEndpoint $endpoint)
    {
    }

    public function __invoke(Request $request): JsonResponse
    {
        $r = $this->endpoint->handle(
            $request->getMethod(),
            [
                'Origin' => (string) $request->headers->get('Origin', ''),
                'Host' => $request->getHttpHost(),
                'Content-Type' => (string) $request->headers->get('Content-Type', ''),
            ],
            (string) $request->getContent(),
        );
        return new JsonResponse($r['status'] === 204 ? null : $r['body'], $r['status'], $r['headers']);
    }
}
