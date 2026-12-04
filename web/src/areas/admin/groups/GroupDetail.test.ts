import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import { ApiError } from '@/api/client'
import { fakeGroup, fakeMe } from '@/test/helpers'

const groups = {
  get: vi.fn(),
  update: vi.fn(),
  members: vi.fn(),
  addMember: vi.fn(),
  removeMember: vi.fn(),
  remove: vi.fn(),
  memberGroups: vi.fn(),
  addMemberGroup: vi.fn(),
  removeMemberGroup: vi.fn(),
  memberOf: vi.fn(),
  transitiveMembers: vi.fn(),
}
vi.mock('@/api/directory', () => ({ groups, users: { list: vi.fn() } }))
vi.mock('@/api/applications', () => ({ applications: { list: vi.fn() } }))

const { default: GroupDetail } = await import('./GroupDetail.vue')
const { default: PrincipalPicker } = await import('@/components/PrincipalPicker.vue')
const { useAuthStore } = await import('@/stores/auth')

const group = fakeGroup()
const empty = { items: [], next_cursor: null }

async function mountDetail() {
  const pinia = createPinia()
  setActivePinia(pinia)
  useAuthStore().setMe(fakeMe({ directory_roles: ['UserAdmin'] }))
  const blank = { render: () => null }
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/admin/groups', name: 'admin-groups', component: blank },
      { path: '/admin/groups/:id', name: 'admin-group', component: GroupDetail },
      { path: '/admin/users/:id', name: 'admin-user', component: blank },
    ],
  })
  await router.push('/admin/groups/g1')
  const w = mount(GroupDetail, { global: { plugins: [pinia, router] } })
  await flushPromises()
  return w
}

beforeEach(() => {
  Object.values(groups).forEach((f) => f.mockReset())
  groups.get.mockResolvedValue(group)
  groups.members.mockResolvedValue(empty)
  groups.memberGroups.mockResolvedValue(empty)
  groups.memberOf.mockResolvedValue(empty)
  groups.transitiveMembers.mockResolvedValue(empty)
})

const member = {
  email: 'pat@example.com',
  display_name: 'Pat',
  user_type: 'member' as const,
  email_verified: true,
  disabled: false,
  must_change_password: false,
  has_password: false,
  managed: false,
  created_at: '',
  updated_at: '',
}

describe('GroupDetail', () => {
  it('marks memberships a group mapping keeps', async () => {
    groups.members.mockResolvedValue({
      items: [
        { ...member, id: 'u1', manual: true, idp_id: null },
        { ...member, id: 'u2', manual: false, idp_id: 'idp1' },
        { ...member, id: 'u3', manual: true, idp_id: 'idp1' },
      ],
      next_cursor: null,
    })
    const w = await mountDetail()
    const badges = w.findAll('[data-testid=mapped-badge]').map((b) => b.text())
    expect(badges).toEqual(['Group mapping', 'Manual + mapping'])
    expect(w.findAll('tbody tr')[1]?.find('[data-testid=mapped-badge]').attributes('title')).toContain(
      'next sign-in',
    )
  })

  it('warns that apply manages the group only when it does', async () => {
    const plain = await mountDetail()
    expect(plain.find('[data-testid=managed-note]').exists()).toBe(false)

    groups.get.mockResolvedValue({ ...group, managed: true })
    const managed = await mountDetail()
    const note = managed.find('[data-testid=managed-note]')
    expect(note.text()).toContain('Managed by oauth apply')
    expect(note.text()).toContain('declared members')
    expect(note.text()).toContain('beyond letter case')
  })

  it('refreshes the effective members when a member is added', async () => {
    groups.addMember.mockResolvedValue(undefined)
    const w = await mountDetail()
    expect(w.text()).toContain('Effective members')
    expect(groups.transitiveMembers).toHaveBeenCalledTimes(1)
    const picker = w.findAllComponents(PrincipalPicker).find((c) => c.props('kind') === 'user')
    picker?.vm.$emit('select', { id: 'u9', label: 'Kim', detail: '' })
    await flushPromises()
    expect(groups.addMember).toHaveBeenCalledWith('g1', 'u9')
    expect(groups.transitiveMembers).toHaveBeenCalledTimes(2)
  })

  it('shows a taken name (409) in the properties form', async () => {
    const w = await mountDetail()
    groups.update.mockRejectedValue(
      new ApiError(409, {
        error: 'conflict',
        error_description: 'another group already has this name (letter case is ignored)',
      }),
    )
    await w.find('#gd-name').setValue('Approvers')
    await w.find('form').trigger('submit')
    await flushPromises()

    expect(groups.update).toHaveBeenCalledWith('g1', { display_name: 'Approvers', description: '' })
    const alert = w.find('form [role=alert]')
    expect(alert.text()).toContain('already has this name')
    expect(w.find('#gd-name-hint').text()).toContain('ignoring letter case')
  })
})
