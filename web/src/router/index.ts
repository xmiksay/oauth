import {
  createRouter,
  createWebHistory,
  type RouteLocationNormalized,
  type RouteRecordRaw,
} from 'vue-router'
import { systemAdminUrl, useTenantStore } from '@/stores/tenant'
import { tenantBasePath } from '@/lib/base'
import { useAuthStore } from '@/stores/auth'
import type { SpaArea } from '@/auth/oidc'
import { adminRoutes } from './admin'

declare module 'vue-router' {
  interface RouteMeta {
    /** Signed-in area (OIDC client) the route belongs to. */
    area?: SpaArea
    /** The OIDC redirect target: must not itself trigger a sign-in. */
    callback?: boolean
    title?: string
    /** false = the page title leaves out the area's name (the portal isn't "My Account"). */
    areaInTitle?: boolean
  }
}

const AuthCallback = () => import('@/components/AuthCallback.vue')
const PasswordLinkPage = () => import('@/areas/email/PasswordLinkPage.vue')

const routes: RouteRecordRaw[] = [
  {
    // Rides on the My Account client: every user may use it, no extra OIDC app needed.
    path: '/',
    name: 'portal',
    component: () => import('@/areas/portal/PortalPage.vue'),
    meta: { area: 'myaccount', title: 'Dashboard', areaInTitle: false },
  },
  {
    path: '/login',
    name: 'login',
    component: () => import('@/areas/login/LoginPage.vue'),
    meta: { title: 'Sign in' },
  },
  // Emailed links: public (no `area`), the token itself authorizes the action.
  {
    path: '/login/reset',
    name: 'password-reset',
    component: PasswordLinkPage,
    props: { mode: 'reset' },
    meta: { title: 'Reset password' },
  },
  {
    path: '/login/invite',
    name: 'invite',
    component: PasswordLinkPage,
    props: { mode: 'invite' },
    meta: { title: 'Set your password' },
  },
  {
    // Outranks the `/myaccount` subtree (static path), so it skips that area's sign-in.
    path: '/myaccount/verify-email',
    name: 'verify-email',
    component: () => import('@/areas/email/VerifyEmailPage.vue'),
    meta: { title: 'Confirm email address' },
  },
  {
    // Device code verification (RFC 8628): public; the code starts a normal sign-in.
    path: '/device',
    name: 'device',
    component: () => import('@/areas/device/DevicePage.vue'),
    meta: { title: 'Sign in on a device' },
  },
  {
    path: '/logout',
    name: 'logout',
    component: () => import('@/areas/logout/LogoutPage.vue'),
    meta: { title: 'Sign out' },
  },
  {
    path: '/myaccount/callback',
    name: 'myaccount-callback',
    component: AuthCallback,
    meta: { area: 'myaccount', callback: true },
  },
  {
    path: '/myaccount',
    component: () => import('@/areas/myaccount/MyAccountLayout.vue'),
    meta: { area: 'myaccount' },
    children: [
      {
        path: '',
        name: 'myaccount',
        component: () => import('@/areas/myaccount/ProfilePage.vue'),
        meta: { title: 'Profile' },
      },
      {
        path: 'security',
        name: 'myaccount-security',
        component: () => import('@/areas/myaccount/SecurityPage.vue'),
        meta: { title: 'Security info' },
      },
      {
        path: 'sessions',
        name: 'myaccount-sessions',
        component: () => import('@/areas/myaccount/SessionsPage.vue'),
        meta: { title: 'Devices & sessions' },
      },
      {
        path: 'apps',
        name: 'myaccount-apps',
        component: () => import('@/areas/myaccount/AppsPage.vue'),
        meta: { title: 'App permissions' },
      },
      {
        path: 'notifications',
        name: 'myaccount-notifications',
        component: () => import('@/areas/myaccount/NotificationsPage.vue'),
        meta: { title: 'Notifications' },
      },
    ],
  },
  {
    path: '/admin/callback',
    name: 'admin-callback',
    component: AuthCallback,
    meta: { area: 'admin', callback: true },
  },
  {
    path: '/admin',
    component: () => import('@/areas/admin/AdminLayout.vue'),
    meta: { area: 'admin' },
    children: adminRoutes,
  },
  {
    path: '/:pathMatch(.*)*',
    name: 'not-found',
    component: () => import('@/components/NotFound.vue'),
    meta: { title: 'Page not found' },
  },
]

export const router = createRouter({
  // A realm tenant's routes live under `/realms/{slug}/` (`lib/base`).
  history: createWebHistory(`${tenantBasePath()}/`),
  routes,
})

router.beforeEach(async (to) => {
  if (!useTenantStore().slug) {
    // Only the dev apex (`localhost:5173`, which Vite serves) without an APEX_TENANT in the
    // dev `.env` gets here; the server redirects its own apex the same way when no tenant is
    // placed on it.
    window.location.replace(systemAdminUrl())
    return false
  }
  const area = to.meta.area
  if (!area || to.meta.callback) return true
  // false = the browser is already on its way to the authorize endpoint.
  return useAuthStore().ensureSignedIn(area, to.fullPath)
})

const AREA_NAMES: Record<SpaArea, string> = { admin: 'Admin center', myaccount: 'My Account' }

/** "Users · Admin center · contoso" — child meta wins over the parent's. */
export function pageTitle(
  to: Pick<RouteLocationNormalized, 'meta'>,
  tenant: string | null,
): string {
  const area = to.meta.area && to.meta.areaInTitle !== false ? AREA_NAMES[to.meta.area] : null
  return [to.meta.title, area, tenant].filter(Boolean).join(' · ') || 'oauth'
}

router.afterEach((to) => {
  document.title = pageTitle(to, useTenantStore().slug)
})
