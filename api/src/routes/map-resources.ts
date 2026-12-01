// Mapbox resources. Keep the provider host and supported tilesets fixed.
const vectorSets = new Set([
  'mapbox.mapbox-streets-v8',
  'mapbox.mapbox-streets-v8-lite',
  'mapbox.mapbox-bathymetry-v2',
  'mapbox.mapbox-terrain-v3',
  'mapbox.mapbox-terrain-v2',
  'mapbox.mapbox-models-v1',
  'mapbox.hd-road-v1-bounded',
  'mapbox.indoor-v3',
  'mapbox.mapbox-landmark-pois-v1',
  'mapbox.procedural-buildings-v1',
])
const modelSets = new Set(['mapbox.mapbox-3dbridges-v1', 'mapbox.mapbox-3dbuildings-v1', 'mapbox.mapbox-3dbuildings-v1-meshopt-v2-lod', 'mapbox.mapbox-3d-events'])
const rasterSets = new Set(['mapbox.mapbox-terrain-dem-v1', 'mapbox.mapbox-landmark-icons-v1'])
const validTile = (z: string, x: string, y: string) => Number(z) <= 22 && Number(x) < 2 ** Number(z) && Number(y) < 2 ** Number(z)
const validSets = (sets: string, allowed: Set<string>) => sets.split(',').length <= 4 && sets.split(',').every((id) => allowed.has(id))

export function standardMapResource(path: string): { json: boolean; allowed: string[] } | undefined {
  if (/^\/styles\/v1\/mapbox\/(standard|dark-v11|streets-v12)$/.test(path)) return { json: true, allowed: ['sdk', 'language', 'worldview'] }
  if (/^\/styles\/v1\/mapbox\/(standard|dark-v11|streets-v12)(?:\/[a-z0-9]{1,64})?\/(?:sprite(?:@2x)?\.(?:json|png)|iconset\.pbf)$/.test(path)) return { json: path.endsWith('.json'), allowed: [] }
  if (/^\/fonts\/v1\/mapbox\/(?:[a-zA-Z0-9,_-]|%20){1,200}\/\d{1,5}-\d{1,5}\.pbf$/.test(path)) return { json: false, allowed: [] }
  if (/^\/models\/v1\/mapbox\/[a-zA-Z0-9_-]{1,100}\.glb$/.test(path)) return { json: false, allowed: [] }
  const source = path.match(/^\/v4\/([a-z0-9.,-]+)\.json$/)
  if (source && validSets(source[1], new Set([...vectorSets, ...modelSets, ...rasterSets]))) return { json: true, allowed: ['secure', 'language', 'worldview'] }
  const vector = path.match(/^\/v4\/([a-z0-9.,-]+)\/(\d+)\/(\d+)\/(\d+)\.vector\.pbf$/)
  if (vector && validSets(vector[1], vectorSets) && validTile(vector[2], vector[3], vector[4])) return { json: false, allowed: ['sku', 'language', 'worldview'] }
  const model = path.match(/^\/3dtiles\/v1\/([a-z0-9.-]+)\/(\d+)\/(\d+)\/(\d+)\.glb$/)
  if (model && modelSets.has(model[1]) && validTile(model[2], model[3], model[4])) return { json: false, allowed: ['sku'] }
  const raster = path.match(/^\/(raster|rasterarrays)\/v1\/([a-z0-9.-]+)\/(\d+)\/(\d+)\/(\d+)(?:@2x)?\.(webp|png|mrt)$/)
  if (raster && rasterSets.has(raster[2]) && validTile(raster[3], raster[4], raster[5])) return { json: false, allowed: ['sku', 'jobid'] }
}
