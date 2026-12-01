export {}

// Cloudflare owns web builds. GitHub Actions owns native releases.
const account = '558df022e422781a34f239d7de72c8ae'
const buildId = process.env.WORKERS_CI_BUILD_UUID
const workerTag = process.env.ASIUS_BUILD_WORKER_TAG

async function api(path: string) {
  const response = await fetch(`https://api.cloudflare.com/client/v4/accounts/${account}${path}`, {
    headers: { Authorization: `Bearer ${process.env.CLOUDFLARE_API_TOKEN}` },
  })
  const data = (await response.json()) as { success: boolean; result: any }
  if (!response.ok || !data.success) throw new Error(`Cannot verify deployment: ${path}`)
  return data.result
}

async function currentMaster() {
  const head = Bun.spawnSync(['git', 'rev-parse', 'HEAD'], { stdout: 'pipe', stderr: 'inherit' })
  const remote = Bun.spawnSync(['git', 'ls-remote', 'origin', 'refs/heads/master'], { stdout: 'pipe', stderr: 'inherit' })
  const revision = head.stdout.toString().trim()
  if (head.exitCode || remote.exitCode || remote.stdout.toString().split(/\s/)[0] !== revision) throw new Error('A newer master revision must deploy')
  if (process.env.WORKERS_CI_COMMIT_SHA && process.env.WORKERS_CI_COMMIT_SHA !== revision) throw new Error('Unexpected checkout revision')
}

if (buildId) {
  if (!workerTag || process.env.WORKERS_CI_BRANCH !== 'master') throw new Error('Production requires the master Cloudflare build')
  const deadline = Date.now() + 5 * 60_000
  while (true) {
    const builds = (await api(`/builds/workers/${workerTag}/builds?per_page=100`)) as { build_uuid: string; created_on: string; status: string }[]
    const current = builds.find((build) => build.build_uuid === buildId)
    if (!current) throw new Error('Current build is missing')
    if (!builds.some((build) => build.created_on < current.created_on && build.status !== 'stopped')) break
    if (Date.now() >= deadline) throw new Error('An older deployment is still running; retry after it finishes')
    console.log('Waiting for an older deployment')
    await Bun.sleep(10_000)
  }
  await currentMaster()
}

async function deploy(config: string, name: string) {
  const env = { ...process.env }
  if (buildId) {
    await currentMaster()
    const service = await api(`/workers/services/${name}`)
    const tag = service.default_environment?.script?.tag
    if (!tag) throw new Error(`Missing Worker identity for ${name}`)
    env.WRANGLER_CI_MATCH_TAG = tag
    delete env.WRANGLER_CI_OVERRIDE_NAME
  }
  const child = Bun.spawn(['bun', 'x', '--no-install', 'wrangler', 'deploy', '--config', config], { env, stdin: 'inherit', stdout: 'inherit', stderr: 'inherit' })
  if (await child.exited) throw new Error(`Deployment failed: ${name}`)
}

// Storage binds to the device registry in the API Worker.
await deploy('api/wrangler.jsonc', 'asius-api')
await deploy('storage/wrangler.jsonc', 'asius-storage')
await import('./smoke')
