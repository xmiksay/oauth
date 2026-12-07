// @vitest-environment node
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

// The server sends `script-src 'self'; style-src 'self'` with no `unsafe-inline`
// (crates/server/src/headers.rs): an inline script, `<style>` or `style=""` would be
// blocked in production. Vue's static-content stringification turns a static `style=""`
// into innerHTML, which CSP blocks too; `:style` bindings (CSSOM) would pass but stay
// out for one simple rule: style with Tailwind classes only. SFC `<style>` blocks are fine:
// Vite extracts them into the `/assets/*.css` files.
const root = fileURLToPath(new URL('.', import.meta.url))

function vueFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name)
    if (e.isDirectory()) return vueFiles(path)
    return e.name.endsWith('.vue') ? [path] : []
  })
}

function template(sfc: string): string {
  const start = sfc.indexOf('<template>')
  const end = sfc.lastIndexOf('</template>')
  return start < 0 || end < 0 ? '' : sfc.slice(start, end)
}

describe('strict CSP compatibility', () => {
  it('index.html has no inline script or style', () => {
    const html = readFileSync(join(root, 'index.html'), 'utf8')
    for (const tag of html.match(/<script\b[^>]*>/g) ?? []) {
      expect(tag).toMatch(/\ssrc=/)
    }
    expect(html).not.toMatch(/<style\b/)
    expect(html).not.toMatch(/\sstyle=/)
    expect(html).not.toMatch(/\son[a-z]+=/)
  })

  it.each(vueFiles(join(root, 'src')).map((f) => [f.slice(root.length)]))(
    '%s has no inline style or v-html',
    (file) => {
      const sfc = readFileSync(join(root, file), 'utf8')
      const tpl = template(sfc)
      expect(tpl).not.toMatch(/\s(?::|v-bind:)?style=/)
      expect(tpl).not.toMatch(/\sv-html=/)
    },
  )
})
