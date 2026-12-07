<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { tenants, type CreatedTenant } from '@/api/access'
import type { CreatablePlacement } from '@/api/types'
import { useAction } from '@/composables/useAction'
import ModalDialog from '@/components/ModalDialog.vue'
import ErrorAlert from '@/components/ErrorAlert.vue'
import { CREATABLE_PLACEMENTS, PLACEMENT_LABELS, isCustom, previewBaseUrl } from './placement'

/** A system Global Admin creates a tenant; the placement is fixed from then on. */
const props = defineProps<{ open: boolean }>()
const emit = defineEmits<{ close: []; created: [res: CreatedTenant] }>()

const blank = () => ({
  slug: '',
  display_name: '',
  admin_email: '',
  admin_display_name: '',
  placement: 'subdomain' as CreatablePlacement,
  host: '',
})
const form = ref(blank())
const { busy, error, run } = useAction()

watch(
  () => props.open,
  (open) => {
    if (!open) return
    form.value = blank()
    error.value = null
  },
)

const custom = computed(() => isCustom(form.value.placement))
const preview = computed(() =>
  previewBaseUrl(form.value.placement, form.value.slug.trim() || 'slug', form.value.host.trim() || 'host'),
)

async function create() {
  if (busy.value) return
  const f = form.value
  const res = await run(() =>
    tenants.create({
      slug: f.slug.trim(),
      display_name: f.display_name.trim(),
      admin_email: f.admin_email.trim(),
      ...(f.admin_display_name.trim() ? { admin_display_name: f.admin_display_name.trim() } : {}),
      placement: f.placement,
      // A host typed before switching back to a derived placement must not reach the server (400).
      ...(isCustom(f.placement) ? { host: f.host.trim() } : {}),
    }),
  )
  if (res) emit('created', res)
}
</script>

<template>
  <ModalDialog
    :open="open"
    title="New tenant"
    @close="busy || emit('close')"
  >
    <form
      id="create-tenant"
      class="space-y-4"
      @submit.prevent="create"
    >
      <div>
        <label
          class="label"
          for="nt-slug"
        >Slug</label>
        <input
          id="nt-slug"
          v-model="form.slug"
          class="input font-mono"
          pattern="[a-z0-9][a-z0-9\-]{0,61}[a-z0-9]"
          required
        >
        <p class="hint">
          2–63 lowercase letters, digits and dashes (not at the end).
        </p>
      </div>
      <div>
        <label
          class="label"
          for="nt-placement"
        >Placement</label>
        <select
          id="nt-placement"
          v-model="form.placement"
          class="input"
        >
          <option
            v-for="p in CREATABLE_PLACEMENTS"
            :key="p"
            :value="p"
          >
            {{ PLACEMENT_LABELS[p] }}
          </option>
        </select>
        <p class="hint">
          Fixed once created. Realm tenants share their host's browser origin with each other;
          a tenant needing strong isolation belongs on its own host (subdomain or custom domain).
        </p>
      </div>
      <div v-if="custom">
        <label
          class="label"
          for="nt-host"
        >Custom host</label>
        <input
          id="nt-host"
          v-model="form.host"
          class="input font-mono"
          placeholder="login.contoso.com"
          pattern="\s*[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)+\s*"
          maxlength="253"
          autocapitalize="off"
          spellcheck="false"
          required
        >
        <p class="hint">
          A lowercase DNS name (IDN as punycode) without port, not this service's domain or a
          name under it. DNS, TLS and ingress for it are set up outside this service.
        </p>
      </div>
      <p class="hint">
        Issuer and base URL:
        <span
          class="font-mono"
          data-testid="nt-preview"
        >{{ preview }}</span>
      </p>
      <div>
        <label
          class="label"
          for="nt-name"
        >Display name</label>
        <input
          id="nt-name"
          v-model="form.display_name"
          class="input"
          required
        >
      </div>
      <div>
        <label
          class="label"
          for="nt-email"
        >First administrator's email</label>
        <input
          id="nt-email"
          v-model="form.admin_email"
          class="input"
          type="email"
          required
        >
      </div>
      <div>
        <label
          class="label"
          for="nt-admin-name"
        >Administrator's display name (optional)</label>
        <input
          id="nt-admin-name"
          v-model="form.admin_display_name"
          class="input"
        >
      </div>
      <ErrorAlert :error="error" />
    </form>
    <template #actions>
      <button
        type="button"
        class="btn"
        :disabled="busy"
        @click="emit('close')"
      >
        Cancel
      </button>
      <button
        type="submit"
        form="create-tenant"
        class="btn btn-primary"
        :disabled="busy"
      >
        Create
      </button>
    </template>
  </ModalDialog>
</template>
