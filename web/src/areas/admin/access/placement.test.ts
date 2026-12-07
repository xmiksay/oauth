import { describe, expect, it } from 'vitest'
import { CREATABLE_PLACEMENTS, isCustom, previewBaseUrl } from './placement'

const prod = { protocol: 'https:', host: 'system.id.example.com', port: '' }
const dev = { protocol: 'http:', host: 'system.localhost:5173', port: '5173' }

describe('previewBaseUrl', () => {
  it('derives subdomain and apex realm tenants from the apex', () => {
    expect(previewBaseUrl('subdomain', 'acme', '', prod)).toBe('https://acme.id.example.com')
    expect(previewBaseUrl('apex_realm', 'acme', '', prod)).toBe(
      'https://id.example.com/realms/acme',
    )
    expect(previewBaseUrl('subdomain', 'acme', '', dev)).toBe('http://acme.localhost:5173')
    expect(previewBaseUrl('apex_realm', 'acme', '', dev)).toBe(
      'http://localhost:5173/realms/acme',
    )
  })

  it("puts custom tenants on their host with PUBLIC_URL's scheme and port", () => {
    expect(previewBaseUrl('custom', 'acme', 'login.contoso.com', prod)).toBe(
      'https://login.contoso.com',
    )
    expect(previewBaseUrl('custom_realm', 'acme', 'login.contoso.com', prod)).toBe(
      'https://login.contoso.com/realms/acme',
    )
    expect(previewBaseUrl('custom', 'acme', 'login.contoso.test', dev)).toBe(
      'http://login.contoso.test:5173',
    )
  })
})

describe('placements', () => {
  it('never offers apex on creation', () => {
    expect(CREATABLE_PLACEMENTS).not.toContain('apex')
    expect(CREATABLE_PLACEMENTS.filter(isCustom)).toEqual(['custom', 'custom_realm'])
  })
})
