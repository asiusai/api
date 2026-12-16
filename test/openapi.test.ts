import { expect, test } from 'bun:test'
import worker, { apiOpenApiDocument } from '../api/src/worker.ts'
import { storageOpenApiDocument } from '../storage/src/routes.ts'
import { createStorageFetch } from '../storage/src/server.ts'

test('API Worker serves a valid OpenAPI 3.1 document at /openapi.json', async () => {
  const doc = apiOpenApiDocument()
  expect(doc.openapi).toBe('3.1.0')
  expect(doc.info.title).toBe('Asius API')
  expect(Object.keys(doc.paths ?? {})).toContain('/health')
  expect(Object.keys(doc.paths ?? {})).toContain('/v1/devices/{address}/registration')
  expect(Object.keys(doc.paths ?? {})).toContain('/v1/turn/credentials')
  expect(Object.keys(doc.paths ?? {})).toContain('/v1/nav/search')
  expect(Object.keys(doc.paths ?? {})).toContain('/v1/devices/{address}/relay/{identity}')
  expect(Object.keys(doc.paths ?? {})).toContain('/v1/pairing/{session}/{identity}')

  const res = await worker.fetch(new Request('https://api.asius.ai/openapi.json'), {} as never)
  expect(res.status).toBe(200)
  expect(res.headers.get('access-control-allow-origin')).toBe('*')
  const json = (await res.json()) as { openapi: string; paths: Record<string, unknown> }
  expect(json.openapi).toBe('3.1.0')
  expect(Object.keys(json.paths)).toEqual(Object.keys(doc.paths ?? {}))
})

test('Storage server serves a valid OpenAPI 3.1 document at /openapi.json', async () => {
  const doc = storageOpenApiDocument()
  expect(doc.openapi).toBe('3.1.0')
  expect(doc.info.title).toBe('Asius Storage API')
  expect(Object.keys(doc.paths ?? {})).toContain('/health')
  expect(Object.keys(doc.paths ?? {})).toContain('/v1/config')
  expect(Object.keys(doc.paths ?? {})).toContain('/v1/{address}/recordings')
  expect(Object.keys(doc.paths ?? {})).toContain('/v1/{address}/uploads/presign')
  expect(Object.keys(doc.paths ?? {})).toContain('/v1/{address}/downloads/presign')
  expect(Object.keys(doc.paths ?? {})).toContain('/v1/{address}/recordings/{recording}/publication')
  expect(Object.keys(doc.paths ?? {})).not.toContain('/v1/published/{address}/{recording}')

  const handler = createStorageFetch({} as never, {})
  const res = await handler(new Request('https://storage.asius.ai/openapi.json'))
  expect(res.status).toBe(200)
  expect(res.headers.get('access-control-allow-origin')).toBe('*')
  const json = (await res.json()) as { openapi: string; paths: Record<string, unknown> }
  expect(json.openapi).toBe('3.1.0')
  expect(Object.keys(json.paths)).toEqual(Object.keys(doc.paths ?? {}))
})
