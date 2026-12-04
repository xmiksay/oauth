import { describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'

const groups = { transitiveMembers: vi.fn() }
vi.mock('@/api/directory', () => ({ groups }))

const { default: TransitiveMembers } = await import('./TransitiveMembers.vue')

const user = {
  user_type: 'member' as const,
  email_verified: true,
  disabled: false,
  must_change_password: false,
  has_password: false,
  managed: false,
  created_at: '',
  updated_at: '',
}
const top = { id: 'g1', display_name: 'Top' }

describe('TransitiveMembers', () => {
  it('shows each user with the groups it comes through', async () => {
    groups.transitiveMembers.mockResolvedValue({
      items: [
        { ...user, id: 'u1', email: 'ann@example.com', display_name: 'Ann', path: [top] },
        {
          ...user,
          id: 'u2',
          email: 'bob@example.com',
          display_name: '',
          path: [top, { id: 'g2', display_name: 'Mid' }, { id: 'g3', display_name: 'Leaf' }],
        },
      ],
      next_cursor: null,
    })
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/admin/users/:id', name: 'admin-user', component: { render: () => null } },
      ],
    })
    const w = mount(TransitiveMembers, {
      props: { groupId: 'g1' },
      global: { plugins: [router] },
    })
    await flushPromises()
    expect(groups.transitiveMembers).toHaveBeenCalledWith('g1', expect.anything())
    const rows = w.findAll('tbody tr')
    expect(rows[0]?.text()).toContain('Ann')
    expect(rows[0]?.text()).toContain('direct')
    expect(rows[1]?.text()).toContain('bob@example.com')
    expect(rows[1]?.text()).toContain('via Mid → Leaf')
    expect(rows[1]?.find('td[title]').attributes('title')).toBe('Top → Mid → Leaf')
  })
})
