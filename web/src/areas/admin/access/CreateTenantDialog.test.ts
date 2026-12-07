import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { ApiError } from '@/api/client'
import { fakeTenant } from '@/test/helpers'
import { previewBaseUrl } from './placement'

const tenants = { create: vi.fn() }
vi.mock('@/api/access', () => ({ tenants }))

const { default: CreateTenantDialog } = await import('./CreateTenantDialog.vue')

function mountDialog() {
  setActivePinia(createPinia())
  return mount(CreateTenantDialog, { props: { open: true }, attachTo: document.body })
}

async function fill(w: ReturnType<typeof mountDialog>, placement: string, host?: string) {
  await w.find('#nt-slug').setValue('acme')
  await w.find('#nt-name').setValue('Acme')
  await w.find('#nt-email').setValue('ann@acme.test')
  await w.find('#nt-placement').setValue(placement)
  if (host !== undefined) await w.find('#nt-host').setValue(host)
}

async function submit(w: ReturnType<typeof mountDialog>) {
  await w.find('form#create-tenant').trigger('submit')
  await flushPromises()
}

beforeEach(() => {
  document.body.innerHTML = ''
  tenants.create.mockReset()
})

describe('CreateTenantDialog', () => {
  it('offers every placement but apex and asks for a host only for custom ones', async () => {
    const w = mountDialog()
    const options = w.findAll('#nt-placement option').map((o) => o.attributes('value'))
    expect(options).toEqual(['subdomain', 'apex_realm', 'custom', 'custom_realm'])
    expect(w.find('#nt-host').exists()).toBe(false)
    await w.find('#nt-placement').setValue('custom')
    expect(w.find('#nt-host').exists()).toBe(true)
    await w.find('#nt-placement').setValue('custom_realm')
    expect(w.find('#nt-host').exists()).toBe(true)
    await w.find('#nt-placement').setValue('apex_realm')
    expect(w.find('#nt-host').exists()).toBe(false)
  })

  it('previews the issuer of the chosen placement', async () => {
    const w = mountDialog()
    const preview = () => w.find('[data-testid="nt-preview"]').text()
    // The derivation itself is `placement.test.ts`'s; this checks the form feeds it.
    await w.find('#nt-slug').setValue('acme')
    expect(preview()).toBe(previewBaseUrl('subdomain', 'acme', ''))
    await w.find('#nt-placement').setValue('custom_realm')
    await w.find('#nt-host').setValue('login.contoso.com')
    expect(preview()).toBe(previewBaseUrl('custom_realm', 'acme', 'login.contoso.com'))
    expect(preview()).toMatch(/\/\/login\.contoso\.com(:\d+)?\/realms\/acme$/)
  })

  it('sends no host for a derived placement, even one typed before switching', async () => {
    const res = { tenant: fakeTenant(), admin: { id: 'u', email: 'ann@acme.test' }, one_time_password: 'x' }
    tenants.create.mockResolvedValue(res)
    const w = mountDialog()
    await fill(w, 'custom', 'login.acme.test')
    await w.find('#nt-placement').setValue('apex_realm')
    await submit(w)
    expect(tenants.create).toHaveBeenCalledWith({
      slug: 'acme',
      display_name: 'Acme',
      admin_email: 'ann@acme.test',
      placement: 'apex_realm',
    })
    expect(w.emitted('created')).toEqual([[res]])
  })

  it('sends the trimmed host with a custom placement', async () => {
    tenants.create.mockResolvedValue({ tenant: fakeTenant(), admin: {}, one_time_password: 'x' })
    const w = mountDialog()
    await fill(w, 'custom_realm', ' login.acme.test ')
    await submit(w)
    expect(tenants.create).toHaveBeenCalledWith({
      slug: 'acme',
      display_name: 'Acme',
      admin_email: 'ann@acme.test',
      placement: 'custom_realm',
      host: 'login.acme.test',
    })
  })

  it('flags a host the server would refuse for its format, without rewriting it', async () => {
    const w = mountDialog()
    await w.find('#nt-placement').setValue('custom')
    const input = w.find('#nt-host')
    const mismatch = async (v: string) => {
      await input.setValue(v)
      return (input.element as HTMLInputElement).validity.patternMismatch
    }
    for (const good of ['login.contoso.com', ' login.contoso.com ', 'xn--bcher-kva.example', 'a-b.c0.test']) {
      expect(await mismatch(good), good).toBe(false)
    }
    for (const bad of ['Login.Contoso.com', 'host:8443', 'contoso', 'login.contoso.com.', '-a.test', 'a_b.test']) {
      expect(await mismatch(bad), bad).toBe(true)
    }
    expect((input.element as HTMLInputElement).value).toBe('a_b.test')
  })

  it.each([
    [400, 'host must not be the apex or a name under it'],
    [409, 'a custom tenant already serves this host'],
  ])('renders a %i from the server and stays open', async (status, description) => {
    tenants.create.mockRejectedValue(
      new ApiError(status, { error: 'invalid_request', error_description: description }),
    )
    const w = mountDialog()
    await fill(w, 'custom', 'id.example.com')
    await submit(w)
    expect(w.find('[role="alert"]').text()).toContain(description)
    expect(w.emitted('created')).toBeUndefined()
  })
})
