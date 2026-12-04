import { beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import { ApiError } from '@/api/client'
import type { DirectoryRole } from '@/api/types'
import { fakeGroup, fakeMe } from '@/test/helpers'

const groups = {
  list: vi.fn(),
  memberGroups: vi.fn(),
  addMemberGroup: vi.fn(),
  removeMemberGroup: vi.fn(),
  memberOf: vi.fn(),
}
vi.mock('@/api/directory', () => ({ groups, users: { list: vi.fn() } }))
vi.mock('@/api/applications', () => ({ applications: { list: vi.fn() } }))

const { default: GroupNesting } = await import('./GroupNesting.vue')
const { default: PrincipalPicker } = await import('@/components/PrincipalPicker.vue')
const { useAuthStore } = await import('@/stores/auth')

async function mountNesting(roles: DirectoryRole[] = ['UserAdmin']) {
  const pinia = createPinia()
  setActivePinia(pinia)
  useAuthStore().setMe(fakeMe({ directory_roles: roles }))
  const blank = { render: () => null }
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/admin/groups/:id', name: 'admin-group', component: blank }],
  })
  const w = mount(GroupNesting, {
    props: { groupId: 'g1' },
    global: { plugins: [pinia, router] },
  })
  await flushPromises()
  return w
}

beforeEach(() => {
  Object.values(groups).forEach((f) => f.mockReset())
  groups.memberGroups.mockResolvedValue({
    items: [fakeGroup({ id: 'g2', display_name: 'Platform' })],
    next_cursor: null,
  })
  groups.memberOf.mockResolvedValue({
    items: [fakeGroup({ id: 'g3', display_name: 'K8s admins' })],
    next_cursor: null,
  })
})

describe('GroupNesting', () => {
  it('lists member groups and parent groups', async () => {
    const w = await mountNesting()
    expect(groups.memberGroups).toHaveBeenCalledWith('g1', expect.anything())
    expect(w.find('[data-testid=member-groups]').text()).toContain('Platform')
    expect(w.find('[data-testid=member-of]').text()).toContain('K8s admins')
  })

  it('adds a member group and tells the page', async () => {
    groups.addMemberGroup.mockResolvedValue(undefined)
    const w = await mountNesting()
    const picker = w.findComponent(PrincipalPicker)
    expect(picker.props('kind')).toBe('group')
    picker.vm.$emit('select', { id: 'g4', label: 'Devs', detail: '' })
    await flushPromises()
    expect(groups.addMemberGroup).toHaveBeenCalledWith('g1', 'g4')
    expect(groups.memberGroups).toHaveBeenCalledTimes(2)
    expect(w.emitted('changed')).toHaveLength(1)
  })

  it('shows a refused cycle', async () => {
    groups.addMemberGroup.mockRejectedValue(
      new ApiError(400, {
        error: 'bad_request',
        error_description:
          "a group can't be a member of itself, directly or through its member groups",
      }),
    )
    const w = await mountNesting()
    w.findComponent(PrincipalPicker).vm.$emit('select', { id: 'g3', label: 'K8s', detail: '' })
    await flushPromises()
    expect(w.find('[role=alert]').text()).toContain("can't be a member of itself")
    expect(w.emitted('changed')).toBeUndefined()
  })

  it('hides writes from readers', async () => {
    const w = await mountNesting(['ApplicationAdmin'])
    expect(w.findComponent(PrincipalPicker).exists()).toBe(false)
    expect(w.find('[data-testid=member-groups]').text()).not.toContain('Remove')
  })
})
