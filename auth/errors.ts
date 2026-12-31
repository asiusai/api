import { ERROR_STATUS, REQUEST_ID_HEADER, type ErrorCode, type ErrorDetails } from '../schema/errors.ts'

/** A failure with a fixed code. Handlers throw it; the service boundary turns it into the one error shape. */
export class ServiceError extends Error {
  constructor(
    readonly code: ErrorCode,
    message: string,
    readonly details: ErrorDetails = {},
  ) {
    super(message)
  }
}

export const fail = (code: ErrorCode, message: string, details: ErrorDetails = {}): never => {
  throw new ServiceError(code, message, details)
}

export function errorResponse(code: ErrorCode, message: string, details: ErrorDetails = {}, headers: Record<string, string> = {}) {
  return Response.json(
    { error: { code, message, ...details } },
    { status: ERROR_STATUS[code], headers: { 'cache-control': 'no-store', ...(details.retryAfter ? { 'retry-after': String(details.retryAfter) } : {}), ...headers } },
  )
}

/** Known failures keep their code. Anything else is `internal`, and its text never reaches the client. */
export function toErrorResponse(error: unknown) {
  if (error instanceof ServiceError) return errorResponse(error.code, error.message, error.details)
  if (error instanceof Response) return error
  console.error('internal error', error instanceof Error ? `${error.name}: ${error.message}` : 'unknown')
  return errorResponse('internal', 'Internal error')
}

/** Sets the request ID and the fixed security headers on every response of a service. */
export function withRequestId(response: Response, requestId: string, extraHeaders?: ReadonlyArray<readonly [string, string]>) {
  if (response.status === 101) return response
  const headers = new Headers(response.headers)
  headers.set(REQUEST_ID_HEADER, requestId)
  headers.set('x-content-type-options', 'nosniff')
  if (!headers.has('cache-control')) headers.set('cache-control', 'no-store')
  if (extraHeaders) {
    for (const [name, value] of extraHeaders) headers.set(name, value)
  }
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers })
}
