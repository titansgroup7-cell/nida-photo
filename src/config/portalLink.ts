/**
 * Weka link yako ya portal hapa kwenye variable hii, au ijaze moja kwa moja kwenye UI / Secrets (.env).
 * Paste your target portal URL in this variable, or enter it directly in the app workspace / .env.
 */
export const TARGET_PORTAL_URL: string =
  import.meta.env.VITE_TARGET_PORTAL_URL || '';
