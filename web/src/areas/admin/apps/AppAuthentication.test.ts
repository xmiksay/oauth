import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import type { Application, DirectoryRole } from '@/api/types'
import { fakeApp, fakeMe } from '@/test/helpers'

const applications = { get: vi.fn(), update: vi.fn() }
vi.mock('@/api/applications', () => ({ applications }))

const { default: AppAuthentication } = await import('./AppAuthentication.vue')
const { useAuthStore } = await import('@/stores/auth')
const { useApplicationStore } = await import('@/stores/application')

async function mountForm(app: Application, roles: DirectoryRole[] = ['ApplicationAdmin']) {
  const pinia = createPinia()
  setActivePinia(pinia)
  useAuthStore().setMe(fakeMe({ directory_roles: roles }))
  applications.get.mockResolvedValue(app)
  await useApplicationStore().load(app.id)
  const w = mount(AppAuthentication, { global: { plugins: [pinia] } })
  await flushPromises()
  return w
}

beforeEach(() => {
  Object.values(applications).forEach((f) => f.mockReset())
})

describe('AppAuthentication', () => {
  it('sends a back-channel logout URI, and null when cleared', async () => {
    const w = await mountForm(fakeApp())
    const input = w.find('#aa-backchannel')
    applications.update.mockResolvedValue(
      fakeApp({ backchannel_logout_uri: 'https://shop.example/bcl' }),
    )
    await input.setValue(' https://shop.example/bcl ')
    await w.find('form').trigger('submit')
    await flushPromises()
    expect(applications.update).toHaveBeenLastCalledWith('a1', {
      backchannel_logout_uri: 'https://shop.example/bcl',
    })
    applications.update.mockResolvedValue(fakeApp())
    await w.find('#aa-backchannel').setValue('')
    await w.find('form').trigger('submit')
    await flushPromises()
    expect(applications.update).toHaveBeenLastCalledWith('a1', { backchannel_logout_uri: null })
  })

  it('offers the sid flag only with a URI and clears it with the URI', async () => {
    const w = await mountForm(
      fakeApp({
        backchannel_logout_uri: 'https://shop.example/bcl',
        backchannel_logout_session_required: true,
      }),
    )
    const sid = w.find('#aa-backchannel-sid')
    expect(sid.attributes('disabled')).toBeUndefined()
    applications.update.mockResolvedValue(fakeApp())
    await w.find('#aa-backchannel').setValue('')
    expect(sid.attributes('disabled')).toBeDefined()
    await w.find('form').trigger('submit')
    await flushPromises()
    expect(applications.update).toHaveBeenLastCalledWith('a1', {
      backchannel_logout_uri: null,
      backchannel_logout_session_required: false,
    })
  })

  it('edits explicit origins and shows the ones derived from redirect URIs', async () => {
    const w = await mountForm(
      fakeApp({
        redirect_uris: ['https://shop.example/cb'],
        web_origins: ['https://other.example'],
        effective_web_origins: ['https://other.example', 'https://shop.example'],
      }),
    )
    const origins = w.find('#aa-origins')
    expect((origins.element as HTMLTextAreaElement).value).toBe('https://other.example')
    expect(w.find('[data-testid=derived-origins]').text()).toContain('https://shop.example')

    applications.update.mockResolvedValue(fakeApp({ web_origins: ['https://a.example'] }))
    await origins.setValue(' https://a.example \n\n')
    await w.find('form').trigger('submit')
    await flushPromises()
    expect(applications.update).toHaveBeenCalledWith('a1', { web_origins: ['https://a.example'] })
    expect(w.text()).toContain('Saved.')
  })

  it('shows no derived origins when all are explicit, and is read-only for built-ins', async () => {
    const w = await mountForm(
      fakeApp({ builtin: true, web_origins: [], effective_web_origins: [] }),
      ['GlobalAdmin'],
    )
    expect(w.find('[data-testid=derived-origins]').exists()).toBe(false)
    expect(w.find('#aa-origins').attributes('disabled')).toBeDefined()
    expect(w.find('button[type=submit]').exists()).toBe(false)
  })

  it('toggles the device code flow and sends only that change', async () => {
    const w = await mountForm(fakeApp())
    const box = w.find('#aa-device')
    expect((box.element as HTMLInputElement).checked).toBe(false)

    applications.update.mockResolvedValue(fakeApp({ device_code_enabled: true }))
    await box.setValue(true)
    await w.find('form').trigger('submit')
    await flushPromises()
    expect(applications.update).toHaveBeenCalledWith('a1', { device_code_enabled: true })
    expect(w.text()).toContain('Saved.')
  })

  it('shows the device code flag of the app and disables it for built-ins', async () => {
    const w = await mountForm(fakeApp({ builtin: true, device_code_enabled: true }), [
      'GlobalAdmin',
    ])
    const box = w.find('#aa-device')
    expect((box.element as HTMLInputElement).checked).toBe(true)
    expect(box.attributes('disabled')).toBeDefined()
  })

  it('lets a confidential client stop requiring PKCE and sends only that change', async () => {
    const w = await mountForm(fakeApp())
    const box = w.find('#aa-pkce')
    expect((box.element as HTMLInputElement).checked).toBe(true)

    applications.update.mockResolvedValue(fakeApp({ pkce_required: false }))
    await box.setValue(false)
    await w.find('form').trigger('submit')
    await flushPromises()
    expect(applications.update).toHaveBeenCalledWith('a1', { pkce_required: false })
    expect(w.text()).toContain('Saved.')
  })

  it('hides the PKCE toggle for public clients and disables it when read-only', async () => {
    const pub = await mountForm(fakeApp({ client_type: 'public' }))
    expect(pub.find('#aa-pkce').exists()).toBe(false)
    const builtin = await mountForm(fakeApp({ builtin: true }), ['GlobalAdmin'])
    expect(builtin.find('#aa-pkce').attributes('disabled')).toBeDefined()
  })

  it('lets a public client allow localhost and add such a URI in one save', async () => {
    const w = await mountForm(fakeApp({ client_type: 'public' }))
    const box = w.find('#aa-localhost')
    expect((box.element as HTMLInputElement).checked).toBe(false)
    expect(w.text()).toContain('RFC 8252')

    applications.update.mockResolvedValue(
      fakeApp({ client_type: 'public', allow_localhost_redirect: true }),
    )
    await box.setValue(true)
    await w.find('#aa-redirects').setValue('http://localhost/cb')
    await w.find('form').trigger('submit')
    await flushPromises()
    expect(applications.update).toHaveBeenCalledWith('a1', {
      redirect_uris: ['http://localhost/cb'],
      allow_localhost_redirect: true,
    })
  })

  it('hides the localhost toggle for confidential clients', async () => {
    const w = await mountForm(fakeApp())
    expect(w.find('#aa-localhost').exists()).toBe(false)
  })
})
