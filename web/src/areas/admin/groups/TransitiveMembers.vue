<script setup lang="ts">
import { groups } from '@/api/directory'
import type { TransitiveMember } from '@/api/types'
import { usePagedList } from '@/composables/usePagedList'
import ListShell from '@/components/ListShell.vue'

/** Every user in the group directly or through member groups, with the path it comes through. */
const props = defineProps<{ groupId: string }>()
const list = usePagedList<TransitiveMember>((q) => groups.transitiveMembers(props.groupId, q))

defineExpose({ reload: () => list.reload() })

/** The groups below this one, as "via A → B" (empty for a direct member). */
function via(m: TransitiveMember): string {
  const below = m.path.slice(1).map((g) => g.display_name)
  return below.length ? `via ${below.join(' → ')}` : 'direct'
}
</script>

<template>
  <div class="space-y-3">
    <h2 class="font-semibold">
      Effective members
    </h2>
    <p class="hint">
      Every user in this group, directly or through member groups — what tokens and role
      assignments count.
    </p>
    <ListShell
      :list="list"
      empty="No members, directly or through member groups."
    >
      <table
        class="table"
        data-testid="effective-members"
      >
        <thead>
          <tr>
            <th scope="col">
              User
            </th>
            <th scope="col">
              Through
            </th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="m in list.items"
            :key="m.id"
          >
            <td>
              <RouterLink
                :to="{ name: 'admin-user', params: { id: m.id } }"
                class="btn-link"
              >
                {{ m.display_name || m.email }}
              </RouterLink>
              <span class="muted block text-xs">{{ m.email }}</span>
            </td>
            <td
              class="muted"
              :title="m.path.map((g) => g.display_name).join(' → ')"
            >
              {{ via(m) }}
            </td>
          </tr>
        </tbody>
      </table>
    </ListShell>
  </div>
</template>
