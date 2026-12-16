import { OpenAPIHono, type RouteConfig, z } from '@hono/zod-openapi'
import type { Context, Env } from 'hono'
import { ErrorBody } from './errors.ts'

export const ASIUS_SIGNATURE_SECURITY = [{ AsiusSignature: [] }]

export function registerAsiusSecurity(app: OpenAPIHono<any>) {
  app.openAPIRegistry.registerComponent('securitySchemes', 'AsiusSignature', {
    type: 'http',
    scheme: 'Asius',
    description: 'Short-lived ML-DSA-65 signed request proof (`Authorization: Asius <base64url>`).',
  })
}

export function jsonContent<T extends z.ZodTypeAny>(schema: T, description: string) {
  return {
    description,
    content: {
      'application/json': { schema },
    },
  }
}

const ERROR_DESCRIPTIONS: Record<number, string> = {
  400: 'Invalid request or malformed JSON',
  401: 'Missing, expired, replayed, or invalid signature',
  403: 'Forbidden or device not registered',
  404: 'Resource not found',
  405: 'Method not allowed',
  409: 'Conflict or encryption mismatch',
  410: 'Recording deleted or expired',
  412: 'Precondition failed (etag mismatch)',
  413: 'Request body too large',
  426: 'WebSocket upgrade required',
  429: 'Rate limit exceeded',
  502: 'Upstream provider failed',
  503: 'Service unavailable',
  507: 'Storage quota exceeded',
}

export function errorResponses(...statuses: number[]) {
  return Object.fromEntries(statuses.map((status) => [status, jsonContent(ErrorBody, ERROR_DESCRIPTIONS[status] ?? 'Error')]))
}

/**
 * Registers a route in both OpenAPI 3.1 and Hono's router from a single `createRoute()` definition.
 * Handlers keep full control over raw request bytes (required for ML-DSA-65 body hashing) and error ordering.
 */
export function registerRoute<E extends Env>(
  app: OpenAPIHono<E>,
  route: RouteConfig,
  handler: (c: Context<E>) => Response | Promise<Response>,
  honoPath?: string,
) {
  app.openAPIRegistry.registerPath(route)
  app.on([route.method], [honoPath ?? route.path.replaceAll(/\/\{(.+?)\}/g, '/:$1')], handler)
}
