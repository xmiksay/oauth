<script setup lang="ts">
import { storeToRefs } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import { groups } from '@/api/directory'
import type { Group } from '@/api/types'
import { useAction } from '@/composables/useAction'
import { usePagedList } from '@/composables/usePagedList'
import ErrorAlert from '@/components/ErrorAlert.vue'
import ConfirmButton from '@/components/ConfirmButton.vue'
import ListShell from '@/components/ListShell.vue'
import PrincipalPicker, { type Picked } from '@/components/PrincipalPicker.vue'

/** A group's member groups (add / remove) and the groups it is a member of. */
const props = defineProps<{ groupId: string }>()
const emit = defineEmits<{ changed: [] }>()
const { canWriteUsers } = storeToRefs(useAuthStore())

const saver = useAction()
const memberGroups = usePagedList<Group>((q) => groups.memberGroups(props.groupId, q))
const memberOf = usePagedList<Group>((q) => groups.memberOf(props.groupId, q))

async function add(p: Picked) {
  if (await saver.run(() => groups.addMemberGroup(props.groupId, p.id).then(() => true))) {
    await memberGroups.reload()
    emit('changed')
  }
}

function remove(memberId: string) {
  return groups.removeMemberGroup(props.groupId, memberId)
}

async function removed() {
  await memberGroups.reload()
  emit('changed')
}
</script>

<template>
  <div class="grid gap-4 xl:grid-cols-2">
    <div class="space-y-3">
      <h2 class="font-semibold">
        Member groups
      </h2>
      <p class="hint">
        Members of these groups (and of their member groups) are members of this group too.
      </p>
      <PrincipalPicker
        v-if="canWriteUsers"
        kind="group"
        label="Add member group"
        @select="add"
      />
      <ErrorAlert :error="saver.error.value" />
      <ListShell
        :list="memberGroups"
        empty="No member groups."
      >
        <table
          class="table"
          data-testid="member-groups"
        >
          <thead>
            <tr>
              <th scope="col">
                Group
              </th>
              <th scope="col">
                <span class="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="g in memberGroups.items"
              :key="g.id"
            >
              <td>
                <RouterLink
                  :to="{ name: 'admin-group', params: { id: g.id } }"
                  class="btn-link"
                >
                  {{ g.display_name }}
                </RouterLink>
              </td>
              <td class="text-right">
                <ConfirmButton
                  v-if="canWriteUsers"
                  label="Remove"
                  title="Remove member group?"
                  :message="`Remove ${g.display_name} from this group? Its members lose what they had only through it.`"
                  danger
                  :action="() => remove(g.id)"
                  @done="removed"
                />
              </td>
            </tr>
          </tbody>
        </table>
      </ListShell>
    </div>
    <div class="space-y-3">
      <h2 class="font-semibold">
        Member of
      </h2>
      <ListShell
        :list="memberOf"
        empty="Not a member of any group."
      >
        <ul
          class="space-y-1"
          data-testid="member-of"
        >
          <li
            v-for="g in memberOf.items"
            :key="g.id"
          >
            <RouterLink
              :to="{ name: 'admin-group', params: { id: g.id } }"
              class="btn-link"
            >
              {{ g.display_name }}
            </RouterLink>
          </li>
        </ul>
      </ListShell>
    </div>
  </div>
</template>
