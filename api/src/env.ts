import type { DurableObjectNamespace, SecretsStoreSecret } from '@cloudflare/workers-types'
import type { RateLimiter } from './ip-limit.ts'
import type { RegistrationEnv } from './registration.ts'
import type { RelayEnv } from './relay.ts'

export type Env = RegistrationEnv &
  RelayEnv & {
    NONCES: DurableObjectNamespace
    OAUTH: DurableObjectNamespace
    MCP_LIMITER: RateLimiter
    APP_ORIGIN?: string
    MAPBOX_API_TOKEN: SecretsStoreSecret
    DEVICE_SEARCH_LIMITER: RateLimiter
    DEVICE_DIRECTIONS_LIMITER: RateLimiter
    DEVICE_MAP_LIMITER: RateLimiter
    DEVICE_TURN_LIMITER: RateLimiter
    TURN_RATE_LIMITER: RateLimiter
    NAV_RATE_LIMITER: RateLimiter
    MAP_RATE_LIMITER: RateLimiter
    LOCATE_RATE_LIMITER: RateLimiter
    GNSS_RATE_LIMITER: RateLimiter
    CLOUDFLARE_TURN_KEY_ID: string
    CLOUDFLARE_TURN_KEY: SecretsStoreSecret
    TURN_CREDENTIAL_TTL_SECONDS: string
    CF_VERSION_METADATA?: { id: string }
  }
