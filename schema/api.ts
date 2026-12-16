import { z } from 'zod'

/** `GET /health` on the API and on storage. */
export const Health = z.object({ service: z.string(), version: z.string(), status: z.literal('ok') })
export type Health = z.infer<typeof Health>

/** `GET /v1/registration/config` */
export const RegistrationConfig = z.object({ configured: z.boolean(), terms: z.string(), termsUrl: z.string() })
export type RegistrationConfig = z.infer<typeof RegistrationConfig>

/** `GET /v1/devices/<address>/registration` */
export const RegistrationStatus = z.object({ registered: z.boolean() })
export type RegistrationStatus = z.infer<typeof RegistrationStatus>

/**
 * `POST /v1/devices/<address>/registration`, signed by the device. The device builds this body.
 * `factoryCertificate` is the factory signature of the device key (added by the factory registration change).
 */
export const RegistrationRequest = z.object({ terms: z.string().max(64), factoryCertificate: z.string().max(16384).optional() }).strict()
export type RegistrationRequest = z.infer<typeof RegistrationRequest>
export const DeviceRegistration = z.object({ registered: z.literal(true), created: z.boolean() })
export type DeviceRegistration = z.infer<typeof DeviceRegistration>

/** `GET /v1/devices/<address>/storage`: the storage server that holds the device's recordings. Empty: storage off. */
export const StorageHome = z.object({ storage: z.string().max(256), updatedAt: z.number().int().nonnegative() })
export type StorageHome = z.infer<typeof StorageHome>
/** `PUT /v1/devices/<address>/storage`, signed by the device. Signature time orders the writes. */
export const StorageHomeWrite = z.object({ storage: z.string().max(256) }).strict()
export type StorageHomeWrite = z.infer<typeof StorageHomeWrite>

/** `POST /v1/turn/credentials`, signed by the device. Empty body. */
export const IceServer = z.object({ urls: z.union([z.string().min(1), z.array(z.string().min(1)).min(1)]), username: z.string().optional(), credential: z.string().optional() })
export const TurnCredentials = z.object({ iceServers: z.array(IceServer).min(1), expiresAt: z.number().int().positive() })
export type TurnCredentials = z.infer<typeof TurnCredentials>

/** `GET /v1/gnss/ubx-mga-gps-eph`: GPS broadcast ephemerides as UBX-MGA-GPS-EPH messages, 76 bytes each. */
export const GNSS_EPHEMERIS_PATH = '/v1/gnss/ubx-mga-gps-eph'
export const GNSS_EPHEMERIS_CONTENT_TYPE = 'application/vnd.u-blox.ubx'
export const UBX_MGA_GPS_EPH_BYTES = 76

/** `GET /v1/nav/locate`: coarse network position (about 1 km). No signature. */
export const NavLocation = z.object({ latitude: z.number().min(-90).max(90), longitude: z.number().min(-180).max(180) })
export type NavLocation = z.infer<typeof NavLocation>

/**
 * `GET /v1/nav/search?q=&session=&limit=1..10&language=&near=<lon>,<lat>`, signed by the device.
 * `session` (16..64 of `[A-Za-z0-9_-]`) groups the searches and the final place request of one search.
 */
export const NavSuggestion = z.object({ id: z.string().min(1).max(512), name: z.string().max(512), address: z.string().max(1024) })
export const NavSearchResult = z.object({ suggestions: NavSuggestion.array().max(10) })
export type NavSearchResult = z.infer<typeof NavSearchResult>

/** `GET /v1/nav/places/<id>?session=`, signed by the device. */
export const NavPlace = NavSuggestion.extend({ latitude: z.number().min(-90).max(90), longitude: z.number().min(-180).max(180) })
export type NavPlace = z.infer<typeof NavPlace>

/**
 * `GET /v1/nav/directions?from=<lon>,<lat>&to=<lon>,<lat>[&bearing=<deg>][&alternatives=true][&language=]`, signed by the device.
 * Distances in meters, durations in seconds, coordinates `[longitude, latitude]`. `maxspeed` has one entry per
 * geometry segment of the leg: km/h, or null when unknown.
 */
const Position = z.tuple([z.number().min(-180).max(180), z.number().min(-90).max(90)])
const Line = z.object({ coordinates: Position.array() })
const BannerText = z.object({ text: z.string(), type: z.string().optional(), modifier: z.string().optional() })
export const NavStep = z.object({
  distance: z.number().nonnegative(),
  duration: z.number().nonnegative(),
  name: z.string(),
  geometry: Line,
  maneuver: z.object({ type: z.string(), modifier: z.string().optional(), instruction: z.string(), location: Position }),
  bannerInstructions: z.object({ distanceAlongGeometry: z.number().nonnegative(), primary: BannerText, secondary: BannerText.nullable().optional() }).array(),
})
export const NavRoute = z.object({
  distance: z.number().nonnegative(),
  duration: z.number().nonnegative(),
  geometry: Line,
  legs: z.object({ steps: NavStep.array(), maxspeed: z.number().nonnegative().nullable().array() }).array().min(1),
})
export type NavRoute = z.infer<typeof NavRoute>
export const NavDirections = z.object({ routes: NavRoute.array().max(3) })
export type NavDirections = z.infer<typeof NavDirections>

/** `GET /v1/nav/tiles/<z>/<x>/<y>.pbf`, signed by the device: one Mapbox Vector Tile of the street map, zoom 0..16. */
export const NAV_TILE_MAX_ZOOM = 16
