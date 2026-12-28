export type LandingToolSummary = {
  name: string
  description: string
  requirement: 'storage' | 'read' | 'write'
}

const GROUPS: { key: LandingToolSummary['requirement']; title: string; scope: string; note: string }[] = [
  {
    key: 'storage',
    title: 'Routes & recordings',
    scope: 'storage',
    note: 'Decrypt and analyze uploaded routes, logs, and CAN data. Works while the device is offline.',
  },
  {
    key: 'read',
    title: 'View & navigate',
    scope: 'read',
    note: 'Read live device state, settings, params, and network status, or set navigation. Needs the device online.',
  },
  {
    key: 'write',
    title: 'Full control',
    scope: 'write',
    note: 'Change settings and params, edit files, and run shell commands as user vamos. Blocked while openpilot is engaged.',
  },
]

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (ch) => {
    if (ch === '&') return '&amp;'
    if (ch === '<') return '&lt;'
    if (ch === '>') return '&gt;'
    if (ch === '"') return '&quot;'
    return '&#39;'
  })
}

export function mcpLandingPage(requestOrigin: string, tools: readonly LandingToolSummary[], headOnly = false): Response {
  const mcpUrl = `${requestOrigin.replace(/\/$/, '')}/mcp`
  const nonce = crypto.randomUUID().replace(/-/g, '')
  const cliConfig = JSON.stringify(
    {
      mcpServers: {
        asius: {
          type: 'http',
          url: mcpUrl,
          headers: {
            Authorization: 'Bearer <your-agent-token>',
          },
        },
      },
    },
    null,
    2,
  )
  const claudeCmd = `claude mcp add --transport http asius ${mcpUrl} --header "Authorization: Bearer <your-agent-token>"`

  const toolSections = GROUPS.map((group) => {
    const items = tools.filter((tool) => tool.requirement === group.key)
    const rows = items
      .map(
        (tool) => `<li>
          <code class="tool-name">${escapeHtml(tool.name)}</code>
          <span class="tool-desc">${escapeHtml(tool.description)}</span>
        </li>`,
      )
      .join('\n')
    return `<section class="panel group">
      <div class="group-head">
        <div>
          <h3>${escapeHtml(group.title)} <span class="badge">${escapeHtml(group.scope)}</span></h3>
          <p class="muted">${escapeHtml(group.note)}</p>
        </div>
        <span class="count">${items.length} tools</span>
      </div>
      <ul class="tool-list">${rows}</ul>
    </section>`
  }).join('\n')

  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Asius MCP</title>
  <meta name="description" content="Connect AI agents to your Asius device over the Model Context Protocol (MCP).">
  <link rel="icon" href="/icon.svg" type="image/svg+xml">
  <link rel="icon" href="/favicon.ico" sizes="any">
  <style nonce="${nonce}">
    :root {
      --canvas: #070808;
      --panel: #131515;
      --raised: #1b1e1e;
      --line: #25292a;
      --line-strong: #33393a;
      --ink: #f2f4f3;
      --label: #d5dad9;
      --muted: #8b9391;
      --go: #3ee08f;
      --sky: #55a2ff;
    }
    * { box-sizing: border-box; }
    html { background: var(--canvas); color: var(--ink); color-scheme: dark; }
    body {
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      line-height: 1.55;
      -webkit-font-smoothing: antialiased;
    }
    a { color: var(--ink); text-decoration: none; }
    a:hover { color: #fff; }
    a:focus-visible, button:focus-visible { outline: 2px solid var(--sky); outline-offset: 2px; }
    code, pre {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    }
    .wrap {
      max-width: 920px;
      margin: 0 auto;
      padding: 28px 20px 64px;
    }
    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      margin-bottom: 36px;
    }
    .brand {
      display: inline-flex;
      align-items: center;
      gap: 10px;
      font-size: 16px;
      font-weight: 650;
      letter-spacing: -0.02em;
    }
    .brand svg { width: 28px; height: 28px; border-radius: 7px; flex-shrink: 0; }
    nav {
      display: flex;
      align-items: center;
      gap: 16px;
      font-size: 14px;
      font-weight: 600;
    }
    nav a { color: var(--muted); }
    nav a:hover { color: var(--ink); }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 5px 11px;
      border-radius: 999px;
      border: 1px solid var(--line);
      background: var(--panel);
      color: var(--label);
      font-size: 12px;
      font-weight: 600;
      margin-bottom: 14px;
    }
    .dot {
      width: 7px;
      height: 7px;
      border-radius: 999px;
      background: var(--go);
    }
    h1 {
      margin: 0 0 12px;
      font-size: clamp(28px, 4.5vw, 42px);
      font-weight: 650;
      line-height: 1.08;
      letter-spacing: -0.04em;
    }
    .lead {
      margin: 0 0 22px;
      max-width: 66ch;
      color: var(--muted);
      font-size: 16px;
    }
    .endpoint {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
      padding: 10px 10px 10px 16px;
      border-radius: 14px;
      border: 1px solid var(--line-strong);
      background: var(--panel);
      margin-bottom: 28px;
    }
    .endpoint code {
      flex: 1 1 240px;
      font-size: 15px;
      color: var(--ink);
      word-break: break-all;
    }
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      min-height: 38px;
      padding: 0 14px;
      border-radius: 10px;
      border: 0;
      font-size: 13px;
      font-weight: 650;
      cursor: pointer;
      white-space: nowrap;
      transition: filter 150ms ease, background-color 150ms ease, border-color 150ms ease;
    }
    .btn-primary { background: var(--ink); color: #000; }
    .btn-primary:hover { filter: brightness(0.9); }
    .btn-secondary {
      background: var(--raised);
      border: 1px solid var(--line-strong);
      color: var(--ink);
    }
    .btn-secondary:hover { border-color: #4f5655; }
    .grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 16px;
      margin-bottom: 16px;
    }
    .panel {
      border-radius: 16px;
      border: 1px solid var(--line);
      background: var(--panel);
      padding: 20px;
    }
    h2 {
      margin: 0 0 10px;
      font-size: 18px;
      font-weight: 650;
      letter-spacing: -0.02em;
    }
    h3 {
      margin: 0 0 4px;
      font-size: 15px;
      font-weight: 650;
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
    }
    .muted { color: var(--muted); font-size: 14px; margin: 0; }
    .steps {
      margin: 14px 0 0;
      padding-left: 18px;
      display: grid;
      gap: 8px;
      font-size: 14px;
      color: var(--label);
    }
    .steps li::marker { color: var(--muted); font-weight: 650; }
    .steps code, .inline-code {
      padding: 1px 6px;
      border-radius: 6px;
      background: var(--raised);
      border: 1px solid var(--line);
      font-size: 12.5px;
      color: var(--ink);
    }
    .inline-link { color: var(--ink); font-weight: 650; text-decoration: underline; text-underline-offset: 3px; text-decoration-color: var(--line-strong); }
    .inline-link:hover { text-decoration-color: var(--ink); }
    .code-wrap {
      position: relative;
      margin-top: 12px;
      border-radius: 12px;
      border: 1px solid var(--line);
      background: var(--canvas);
      overflow: hidden;
    }
    .code-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 6px 8px 6px 12px;
      border-bottom: 1px solid var(--line);
      background: var(--raised);
      font-size: 12px;
      color: var(--muted);
    }
    .code-bar .btn { min-height: 28px; padding: 0 10px; font-size: 12px; border-radius: 7px; }
    pre {
      margin: 0;
      padding: 12px;
      overflow-x: auto;
      font-size: 12.5px;
      line-height: 1.5;
      color: var(--label);
    }
    .meta-note {
      margin: 14px 0 0;
      font-size: 13px;
      color: var(--muted);
    }
    .section-head {
      margin: 32px 0 12px;
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
    }
    .section-head h2 { margin: 0; }
    .security {
      margin-bottom: 16px;
    }
    .security p { margin: 6px 0 0; font-size: 14px; color: var(--muted); }
    .groups {
      display: grid;
      gap: 14px;
    }
    .group-head {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 14px;
    }
    .badge {
      display: inline-block;
      padding: 1px 8px;
      border-radius: 999px;
      border: 1px solid var(--line-strong);
      background: var(--raised);
      color: var(--label);
      font-size: 11.5px;
      font-weight: 600;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    }
    .count {
      font-size: 12px;
      color: var(--muted);
      white-space: nowrap;
      padding-top: 2px;
    }
    .tool-list {
      list-style: none;
      margin: 0;
      padding: 0;
      display: grid;
      gap: 1px;
      background: var(--line);
      border-radius: 12px;
      overflow: hidden;
      border: 1px solid var(--line);
    }
    .tool-list li {
      display: grid;
      grid-template-columns: 185px minmax(0, 1fr);
      gap: 12px;
      padding: 10px 12px;
      background: var(--canvas);
      align-items: baseline;
    }
    .tool-name {
      font-size: 13px;
      font-weight: 600;
      color: var(--ink);
      word-break: break-word;
    }
    .tool-desc {
      font-size: 13px;
      color: var(--muted);
    }
    footer {
      margin-top: 36px;
      padding-top: 20px;
      border-top: 1px solid var(--line);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      font-size: 13px;
      color: var(--muted);
    }
    .footer-links {
      display: flex;
      flex-wrap: wrap;
      gap: 14px;
    }
    .footer-links a { color: var(--muted); }
    .footer-links a:hover { color: var(--ink); }
    @media (max-width: 740px) {
      .grid { grid-template-columns: 1fr; }
      .tool-list li { grid-template-columns: 1fr; gap: 4px; }
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <a class="brand" href="https://asius.ai">
        <svg viewBox="0 0 128 128" aria-hidden="true">
          <rect width="128" height="128" fill="#181a23"/>
          <g transform="translate(14 14)">
            <path d="M 8 92 L 26 92 L 48.8 14 L 45.8 14 Z" fill="#fff"/>
            <path d="M 74 92 L 92 92 L 54.2 14 L 51.2 14 Z" fill="#fff"/>
          </g>
        </svg>
        <span>Asius MCP</span>
      </a>
      <nav aria-label="Links">
        <a href="https://app.asius.ai">Open app</a>
        <a href="https://asius.ai">asius.ai</a>
      </nav>
    </header>

    <main>
      <div class="pill"><span class="dot" aria-hidden="true"></span>Streamable HTTP · OAuth 2.1</div>
      <h1>Connect an AI agent to your Asius device</h1>
      <p class="lead">
        This URL is a Model Context Protocol (MCP) endpoint, not a web app. Add it to an AI client to analyze driving logs, inspect live device state, or run commands over the encrypted relay.
      </p>

      <div class="endpoint">
        <code id="mcp-url">${escapeHtml(mcpUrl)}</code>
        <button class="btn btn-primary" type="button" data-copy-target="mcp-url">Copy URL</button>
      </div>

      <div class="grid">
        <section class="panel">
          <h2>Web apps (OAuth 2.1)</h2>
          <p class="muted">Works with Gemini, Claude, ChatGPT, and other OAuth MCP clients.</p>
          <ol class="steps">
            <li>Add <code>${escapeHtml(mcpUrl)}</code> as a custom MCP server or connector in your AI app.</li>
            <li>Choose OAuth when prompted. Your browser opens <a class="inline-link" href="https://app.asius.ai">app.asius.ai</a> to approve access.</li>
            <li>Select your online device and pick permissions. If this browser is not paired yet, scan the QR code with a paired phone.</li>
          </ol>
          <p class="meta-note">Supports OAuth 2.1 with PKCE (S256), Client ID Metadata Documents (CIMD), and Dynamic Client Registration (DCR).</p>
        </section>

        <section class="panel">
          <h2>CLI tools &amp; scripts (Bearer token)</h2>
          <p class="muted">Works with Claude Code, Codex, Cursor, OpenCode, or any HTTP MCP client.</p>
          <ol class="steps">
            <li>Open <a class="inline-link" href="https://app.asius.ai">app.asius.ai</a> and go to <code>Settings &gt; Access</code>.</li>
            <li>Select <code>Create agent key</code>, enter a name, and pick permissions.</li>
            <li>Copy the Bearer token and configure your MCP client:</li>
          </ol>
          <div class="code-wrap">
            <div class="code-bar">
              <span>MCP config (JSON)</span>
              <button class="btn btn-secondary" type="button" data-copy-target="mcp-json">Copy</button>
            </div>
            <pre><code id="mcp-json">${escapeHtml(cliConfig)}</code></pre>
          </div>
          <div class="code-wrap">
            <div class="code-bar">
              <span>Claude Code</span>
              <button class="btn btn-secondary" type="button" data-copy-target="claude-cmd">Copy</button>
            </div>
            <pre><code id="claude-cmd">${escapeHtml(claudeCmd)}</code></pre>
          </div>
        </section>
      </div>

      <section class="panel security">
        <h2>Key security and revocation</h2>
        <p>
          Each agent gets its own post-quantum key pair (ML-DSA-65 and X-Wing) authorized directly on your device. Traffic between the MCP endpoint and your device stays end-to-end encrypted, and write tools are blocked while openpilot is engaged. Change permissions or revoke any agent anytime in <span class="inline-code">Settings &gt; Access</span> in the Asius app.
        </p>
      </section>

      <div class="section-head">
        <h2>Available tools</h2>
        <span class="muted">${tools.length} tools across 3 permission scopes</span>
      </div>
      <div class="groups">
        ${toolSections}
      </div>
    </main>

    <footer>
      <span>Endpoint accepts JSON-RPC 2.0 over <code>POST /mcp</code>.</span>
      <div class="footer-links">
        <a href="/.well-known/oauth-protected-resource">OAuth Resource Metadata</a>
        <a href="/.well-known/oauth-authorization-server">OAuth Server Metadata</a>
        <a href="/openapi.json">API OpenAPI</a>
      </div>
    </footer>
  </div>
  <script nonce="${nonce}">
    for (const btn of document.querySelectorAll('[data-copy-target]')) {
      btn.addEventListener('click', async () => {
        const el = document.getElementById(btn.getAttribute('data-copy-target') || '');
        if (!el) return;
        const text = el.textContent || '';
        const orig = btn.textContent;
        try {
          await navigator.clipboard.writeText(text);
          btn.textContent = 'Copied';
        } catch {
          const range = document.createRange();
          range.selectNodeContents(el);
          const sel = window.getSelection();
          if (sel) { sel.removeAllRanges(); sel.addRange(range); }
          btn.textContent = 'Selected';
        }
        window.setTimeout(() => { btn.textContent = orig; }, 1800);
      });
    }
  </script>
</body>
</html>
`

  return new Response(headOnly ? null : html, {
    status: 200,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'vary': 'Accept',
      'referrer-policy': 'no-referrer',
      'x-content-type-options': 'nosniff',
      'content-security-policy': `default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
    },
  })
}
