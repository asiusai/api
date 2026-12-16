import { z } from 'zod'

/**
 * Error codes of the API and storage services. Clients match `error.code` only, never the message.
 * The HTTP status of each code is fixed. Add a code only with its client handling.
 */
export const ERROR_STATUS = {
  bad_request: 400,
  invalid_json: 400,
  unauthorized: 401,
  clock_skew: 401,
  replayed_request: 401,
  forbidden: 403,
  registration_required: 403,
  factory_certificate_required: 403,
  factory_certificate_invalid: 403,
  factory_certificate_mismatch: 403,
  uploads_blocked: 403,
  not_found: 404,
  method_not_allowed: 405,
  conflict: 409,
  encryption_mismatch: 409,
  recording_deleted: 410,
  expired: 410,
  length_required: 411,
  precondition_failed: 412,
  payload_too_large: 413,
  upgrade_required: 426,
  rate_limited: 429,
  internal: 500,
  upstream_failed: 502,
  unavailable: 503,
  device_offline: 503,
  storage_full: 507,
} as const
export type ErrorCode = keyof typeof ERROR_STATUS
export const ErrorCode = z.enum(Object.keys(ERROR_STATUS) as [ErrorCode, ...ErrorCode[]])

/**
 * `{ error: { code, message, ...details } }`. Every response has an `x-request-id` header.
 * Details: `retryAfter` (seconds, also in `retry-after`), `serverTime` (Unix seconds, with `clock_skew`), `etag` (with `precondition_failed`).
 */
export const ErrorBody = z.object({
  error: z.object({
    code: ErrorCode,
    message: z.string(),
    retryAfter: z.number().int().positive().optional(),
    serverTime: z.number().int().optional(),
    etag: z.string().optional(),
  }),
})
export type ErrorBody = z.infer<typeof ErrorBody>
export type ErrorDetails = Omit<ErrorBody['error'], 'code' | 'message'>

export const REQUEST_ID_HEADER = 'x-request-id'

/** Reads the error code of a failed response. Unknown bodies give `internal`. */
export async function responseErrorCode(response: Response): Promise<ErrorCode> {
  try {
    const parsed = ErrorBody.safeParse(await response.clone().json())
    return parsed.success ? parsed.data.error.code : 'internal'
  } catch {
    return 'internal'
  }
}
