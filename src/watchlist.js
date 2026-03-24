/**
 * Vendor watchlist for the KEV monitor.
 *
 * Each string is matched case-insensitively as a substring against the
 * `vendorProject` field in the CISA KEV catalog.
 *
 * CISA KEV uses vendor names like:
 *   "Cisco", "Palo Alto Networks", "Fortinet", "Ivanti", "Microsoft",
 *   "VMware", "F5", "SonicWall", "Juniper Networks", "Citrix"
 *
 * Keep entries specific enough to avoid false matches.
 * "palo alto" matches "Palo Alto Networks" without needing the full string.
 */
export const VENDOR_WATCHLIST = [
  // Network / Firewall / VPN
  'cisco',
  'palo alto',
  'fortinet',
  'juniper',
  'sonicwall',
  'f5',

  // Remote access / identity
  'ivanti',
  'pulse secure',
  'citrix',

  // Infrastructure
  'vmware',
  'microsoft',
];
