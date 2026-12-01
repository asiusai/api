import { expect, test } from 'bun:test'
import { createHash } from 'node:crypto'
import { createS3Storage } from './storage.ts'

test('maintenance lists namespaces with delimiter pagination and batches deletion with integrity checks', async () => {
  const counts: number[] = []
  let fail = false
  const server = Bun.serve({
    port: 0,
    async fetch(request) {
      const url = new URL(request.url)
      if (request.method === 'GET') {
        expect(url.searchParams.get('delimiter')).toBe('/')
        const next = url.searchParams.get('continuation-token')
        if (next) expect(next).toBe('next&token')
        return new Response(
          `<ListBucketResult><CommonPrefixes><Prefix>${next ? 'second' : 'first'}/</Prefix></CommonPrefixes><IsTruncated>${!next}</IsTruncated>${next ? '' : '<NextContinuationToken>next&amp;token</NextContinuationToken>'}</ListBucketResult>`,
        )
      }
      expect(url.searchParams.has('delete')).toBe(true)
      const body = await request.text()
      expect(request.headers.get('content-md5')).toBe(createHash('md5').update(body).digest('base64'))
      expect(request.headers.get('authorization')).toContain('content-md5;')
      counts.push([...body.matchAll(/<Object>/g)].length)
      return new Response(fail ? '<DeleteResult><Error><Key>one</Key><Code>AccessDenied</Code></Error></DeleteResult>' : '<DeleteResult/>')
    },
  })
  try {
    const storage = createS3Storage({ endpoint: `http://localhost:${server.port}`, bucket: 'test', region: 'auto', accessKeyId: 'test', secretAccessKey: 'test', forcePathStyle: true })
    expect(await storage.listNamespaces()).toEqual(['first', 'second'])
    await storage.deleteMany(Array.from({ length: 1005 }, (_, i) => `owner/routes/route/${i}/qlog.zst`))
    expect(counts).toEqual([1000, 5])
    fail = true
    await expect(storage.deleteMany(['owner/routes/one'])).rejects.toThrow('batch delete failed')
  } finally {
    server.stop(true)
  }
})
