import { readdir, unlink } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

// capnp-ts 0.7.0 ships .ts beside .d.ts. Its relative declaration imports select
// those old sources under current TypeScript. Keep its published JS and types.
const root = dirname(fileURLToPath(import.meta.resolve('capnp-ts/package.json')))
async function prepare(directory: string): Promise<void> {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name)
    if (entry.isDirectory()) await prepare(path)
    else if (entry.isFile() && entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts')) await unlink(path)
  }
}
await prepare(join(root, 'src'))
