// The runtime module of the StorageAdmin entrypoint. This repository type-checks with Bun types only,
// and the module form of @cloudflare/workers-types does not declare `cloudflare:workers`.
declare module 'cloudflare:workers' {
  export abstract class WorkerEntrypoint<Env = unknown> {
    protected ctx: import('@cloudflare/workers-types').ExecutionContext
    protected env: Env
    constructor(ctx: import('@cloudflare/workers-types').ExecutionContext, env: Env)
  }
}
