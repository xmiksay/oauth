import { describe, expect, it } from 'vitest'
import { routePath, tenantBasePath, tenantBaseUrl, underBase } from './base'

function docWith(html: string): Document {
  const doc = document.implementation.createHTMLDocument('t')
  doc.head.innerHTML = html
  return doc
}

const APEX = 'https://id.example.com'
const meta = (content: string) => docWith(`<meta name="oauth-tenant-base" content="${content}">`)

describe('tenantBaseUrl', () => {
  it('reads the server-provided base URL', () => {
    expect(tenantBaseUrl(meta(`${APEX}/realms/acme`), APEX)).toBe(`${APEX}/realms/acme`)
    expect(tenantBaseUrl(meta(`${APEX}/realms/acme/`), APEX)).toBe(`${APEX}/realms/acme`)
    expect(tenantBaseUrl(meta('https://acme.id.example.com'), 'https://acme.id.example.com')).toBe(
      'https://acme.id.example.com',
    )
  })

  it('falls back to the page origin', () => {
    expect(tenantBaseUrl(docWith(''), APEX)).toBe(APEX)
    expect(tenantBaseUrl(meta(''), APEX)).toBe(APEX)
    expect(tenantBaseUrl(meta('not a url'), APEX)).toBe(APEX)
    // Never another origin's.
    expect(tenantBaseUrl(meta('https://evil.example/realms/acme'), APEX)).toBe(APEX)
  })
})

describe('tenantBasePath', () => {
  it('is empty for a host tenant and the realm path otherwise', () => {
    expect(tenantBasePath(APEX)).toBe('')
    expect(tenantBasePath(`${APEX}/`)).toBe('')
    expect(tenantBasePath(`${APEX}/realms/acme`)).toBe('/realms/acme')
  })
})

describe('underBase', () => {
  it('prefixes absolute paths only', () => {
    expect(underBase('/api/v1/users', '/realms/acme')).toBe('/realms/acme/api/v1/users')
    expect(underBase('/api/v1/users', '')).toBe('/api/v1/users')
    expect(underBase('https://x.example/a', '/realms/acme')).toBe('https://x.example/a')
    expect(underBase('//x.example/a', '/realms/acme')).toBe('//x.example/a')
  })

  it('defaults to the page (no meta in tests): unchanged', () => {
    expect(underBase('/logout')).toBe('/logout')
  })
})

describe('routePath', () => {
  it('strips the base path from a browser path', () => {
    expect(routePath('/realms/acme/admin/users', '/realms/acme')).toBe('/admin/users')
    expect(routePath('/realms/acme', '/realms/acme')).toBe('/')
    expect(routePath('/realms/acme/', '/realms/acme')).toBe('/')
    expect(routePath('/realms/acmex/admin', '/realms/acme')).toBe('/realms/acmex/admin')
    expect(routePath('/admin', '')).toBe('/admin')
  })
})
