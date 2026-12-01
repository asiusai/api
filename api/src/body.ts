/** Reads at most `limit` bytes. Content-Length alone can be absent or dishonest. Returns undefined when the body is larger. */
export async function readLimitedBody(request: Request, limit: number) {
  if (Number(request.headers.get('content-length') ?? 0) > limit) return
  const reader = request.body?.getReader()
  const chunks: Uint8Array[] = []
  let length = 0
  while (reader) {
    const { done, value } = await reader.read()
    if (done) break
    length += value.byteLength
    if (length > limit) {
      await reader.cancel()
      return
    }
    chunks.push(value)
  }
  const body = new Uint8Array(length)
  let offset = 0
  for (const chunk of chunks) {
    body.set(chunk, offset)
    offset += chunk.byteLength
  }
  return body
}
