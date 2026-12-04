<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { storeToRefs } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import { groups } from '@/api/directory'
import type { Group, GroupMember } from '@/api/types'
import { useAction } from '@/composables/useAction'
import { usePagedList } from '@/composables/usePagedList'
import PageHeader from '@/components/PageHeader.vue'
import ErrorAlert from '@/components/ErrorAlert.vue'
import ConfirmButton from '@/components/ConfirmButton.vue'
import ListShell from '@/components/ListShell.vue'
import ManagedNote from '@/components/ManagedNote.vue'
import PrincipalPicker, { type Picked } from '@/components/PrincipalPicker.vue'
import GroupNesting from './GroupNesting.vue'
import TransitiveMembers from './TransitiveMembers.vue'

const route = useRoute()
const router = useRouter()
const id = String(route.params.id)
const { canWriteUsers } = storeToRefs(useAuthStore())

const group = ref<Group | null>(null)
const name = ref('')
const description = ref('')
const loader = useAction()
const saver = useAction()
// Its own action so a rename error (e.g. the name is taken) shows in the form, not under Members.
const propSaver = useAction()
const members = usePagedList<GroupMember>((q) => groups.members(id, q))
const effective = ref<InstanceType<typeof TransitiveMembers> | null>(null)

async function membersChanged() {
  await members.reload()
  await effective.value?.reload()
}

async function load() {
  const g = await loader.run(() => groups.get(id))
  if (!g) return
  group.value = g
  name.value = g.display_name
  description.value = g.description ?? ''
}

onMounted(load)

async function save() {
  const body = { display_name: name.value.trim(), description: description.value.trim() }
  if (await propSaver.run(() => groups.update(id, body))) await load()
}

async function addMember(p: Picked) {
  if (await saver.run(() => groups.addMember(id, p.id).then(() => true))) await membersChanged()
}

async function remove() {
  await groups.remove(id)
  await router.replace({ name: 'admin-groups' })
}

function removeMember(userId: string) {
  return groups.removeMember(id, userId)
}
</script>

<template>
  <section>
    <PageHeader :title="group?.display_name ?? 'Group'">
      <template #breadcrumb>
        <RouterLink
          :to="{ name: 'admin-groups' }"
          class="btn-link"
        >
          Groups
        </RouterLink>
      </template>
      <template
        v-if="canWriteUsers && group"
        #actions
      >
        <ConfirmButton
          label="Delete"
          title="Delete group?"
          :message="`${group.display_name} and its memberships, member groups and role assignments are deleted.`"
          danger
          :action="remove"
        />
      </template>
    </PageHeader>
    <ErrorAlert :error="loader.error.value" />
    <ManagedNote v-if="group?.managed">
      the next apply restores what the tenant file declares: the description (when the file sets
      one) and the declared members and member groups (those added here and not declared stay). Given a different
      name here (beyond letter case), the group no longer matches the file, so the next apply deletes
      it and creates the declared one anew.
    </ManagedNote>
    <div
      v-if="group"
      class="grid gap-4 xl:grid-cols-2"
    >
      <form
        class="card space-y-4"
        @submit.prevent="save"
      >
        <h2 class="font-semibold">
          Properties
        </h2>
        <div>
          <label
            class="label"
            for="gd-name"
          >Name</label>
          <input
            id="gd-name"
            v-model="name"
            class="input"
            :disabled="!canWriteUsers"
            aria-describedby="gd-name-hint"
            required
          >
          <p
            id="gd-name-hint"
            class="hint"
          >
            Unique in this tenant, ignoring letter case.
          </p>
        </div>
        <div>
          <label
            class="label"
            for="gd-desc"
          >Description</label>
          <input
            id="gd-desc"
            v-model="description"
            class="input"
            :disabled="!canWriteUsers"
          >
        </div>
        <p class="mono muted">
          Object ID {{ group.id }}
        </p>
        <ErrorAlert :error="propSaver.error.value" />
        <button
          v-if="canWriteUsers"
          type="submit"
          class="btn btn-primary"
          :disabled="propSaver.busy.value"
        >
          Save
        </button>
      </form>
      <div class="space-y-3">
        <h2 class="font-semibold">
          Members
        </h2>
        <PrincipalPicker
          v-if="canWriteUsers"
          kind="user"
          label="Add member"
          @select="addMember"
        />
        <ErrorAlert :error="saver.error.value" />
        <ListShell
          :list="members"
          empty="No members yet."
        >
          <table class="table">
            <thead>
              <tr>
                <th scope="col">
                  Member
                </th>
                <th scope="col">
                  <span class="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="m in members.items"
                :key="m.id"
              >
                <td>
                  <RouterLink
                    :to="{ name: 'admin-user', params: { id: m.id } }"
                    class="btn-link"
                  >
                    {{ m.display_name || m.email }}
                  </RouterLink>
                  <span
                    v-if="m.idp_id"
                    class="badge ml-1"
                    data-testid="mapped-badge"
                    :title="
                      m.manual
                        ? 'Also kept by a federation group mapping'
                        : 'Kept by a federation group mapping: removed by hand, it comes back at the user\'s next sign-in while the claim value is there'
                    "
                  >{{ m.manual ? 'Manual + mapping' : 'Group mapping' }}</span>
                  <span class="muted block text-xs">{{ m.email }}</span>
                </td>
                <td class="text-right">
                  <ConfirmButton
                    v-if="canWriteUsers"
                    label="Remove"
                    title="Remove member?"
                    :message="`Remove ${m.email} from this group?`"
                    danger
                    :action="() => removeMember(m.id)"
                    @done="membersChanged"
                  />
                </td>
              </tr>
            </tbody>
          </table>
        </ListShell>
      </div>
    </div>
    <div
      v-if="group"
      class="mt-6 space-y-6"
    >
      <GroupNesting
        :group-id="id"
        @changed="effective?.reload()"
      />
      <TransitiveMembers
        ref="effective"
        :group-id="id"
      />
    </div>
  </section>
</template>
