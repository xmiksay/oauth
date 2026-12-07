<script setup lang="ts">
import { ref } from 'vue'
import { storeToRefs } from 'pinia'
import { tenants, type CreatedTenant } from '@/api/access'
import type { Tenant } from '@/api/types'
import { usePagedList } from '@/composables/usePagedList'
import { useAuthStore } from '@/stores/auth'
import { formatDate } from '@/lib/format'
import PageHeader from '@/components/PageHeader.vue'
import ListShell from '@/components/ListShell.vue'
import ConfirmButton from '@/components/ConfirmButton.vue'
import SecretOnceDialog from '@/components/SecretOnceDialog.vue'
import CreateTenantDialog from './CreateTenantDialog.vue'
import EditTenantDialog from './EditTenantDialog.vue'
import { PLACEMENT_LABELS } from './placement'

const { isSystemAdmin } = storeToRefs(useAuthStore())
const list = usePagedList<Tenant>(tenants.list)
const creating = ref(false)
const oneTime = ref<string[] | null>(null)
const createdFor = ref('')
const editing = ref<Tenant | null>(null)

async function created(res: CreatedTenant) {
  creating.value = false
  createdFor.value = `${res.admin.email} — sign in at ${res.tenant.base_url}/admin`
  oneTime.value = [res.one_time_password]
  await list.reload()
}

function setDisabled(t: Tenant) {
  return tenants.update(t.slug, { disabled: !t.disabled })
}
</script>

<template>
  <section>
    <PageHeader
      title="Tenants"
      description="Directories hosted by this service. Disabled tenants answer 404 everywhere."
    >
      <template #actions>
        <button
          v-if="isSystemAdmin"
          type="button"
          class="btn btn-primary"
          @click="creating = true"
        >
          New tenant
        </button>
      </template>
    </PageHeader>
    <ListShell
      :list="list"
      search-label="Search by slug or name"
      empty="No tenants found."
    >
      <table class="table">
        <thead>
          <tr>
            <th scope="col">
              Name
            </th>
            <th scope="col">
              Slug
            </th>
            <th
              scope="col"
              class="hidden sm:table-cell"
            >
              Placement
            </th>
            <th scope="col">
              Status
            </th>
            <th
              scope="col"
              class="hidden md:table-cell"
            >
              Created
            </th>
            <th scope="col">
              <span class="sr-only">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="t in list.items"
            :key="t.id"
          >
            <td>
              {{ t.display_name }}
              <span
                v-if="t.is_system"
                class="badge ml-1"
              >System</span>
            </td>
            <td class="mono">
              {{ t.slug }}
              <div class="hint">
                <a
                  :href="t.base_url"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="btn-link"
                >{{ t.base_url }}</a>
              </div>
            </td>
            <td class="hidden sm:table-cell">
              {{ PLACEMENT_LABELS[t.placement] }}
              <div
                v-if="t.host"
                class="hint mono"
              >
                {{ t.host }}
              </div>
            </td>
            <td>{{ t.disabled ? 'Disabled' : 'Active' }}</td>
            <td class="hidden md:table-cell">
              {{ formatDate(t.created_at) }}
            </td>
            <td class="space-x-1 text-right whitespace-nowrap">
              <RouterLink
                v-if="!t.is_system"
                :to="{ name: 'admin-tenant-users', params: { slug: t.slug } }"
                class="btn"
              >
                Users
              </RouterLink>
              <button
                type="button"
                class="btn"
                @click="editing = t"
              >
                Edit
              </button>
              <!-- The server refuses disabling the system or the APEX_TENANT tenant (403). -->
              <ConfirmButton
                v-if="!t.is_system && t.placement !== 'apex'"
                :label="t.disabled ? 'Enable' : 'Disable'"
                :title="t.disabled ? 'Enable tenant?' : 'Disable tenant?'"
                :message="
                  t.disabled
                    ? `${t.slug} becomes reachable again.`
                    : `${t.slug} stops working: sign-in, tokens and the API answer 404.`
                "
                :danger="!t.disabled"
                :action="() => setDisabled(t)"
                @done="list.load()"
              />
            </td>
          </tr>
        </tbody>
      </table>
    </ListShell>
    <CreateTenantDialog
      :open="creating"
      @close="creating = false"
      @created="created"
    />
    <EditTenantDialog
      :tenant="editing"
      @close="editing = null"
      @saved="editing = null; list.load()"
    />
    <SecretOnceDialog
      title="Administrator's temporary password"
      :description="createdFor"
      :values="oneTime"
      @close="oneTime = null"
    />
  </section>
</template>
