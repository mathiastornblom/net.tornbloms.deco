/** Keys whose values identify a person, a subscription or a network. */
const PRIVATE_KEY = /^(ip|mac|apn|pin|puk|key)$|_(ip|mac|apn|pin|puk|key)$|^(ip|mac)_|imei|imsi|iccid|msisdn|phone|number|pass|pwd|user|ssid|bssid|name|dns|gateway|mask|device_id|oem_id|hw_id/i;
/** Addresses and long digit strings, wherever they turn up. */
const PRIVATE_VALUE = /\b\d{1,3}(\.\d{1,3}){3}\b|([0-9a-f]{2}[:-]){5}[0-9a-f]{2}|[0-9a-f]{0,4}(:[0-9a-f]{0,4}){3,}|\d{10,}/i;

/** Copy of an API reply that is safe to write to the log. */
export function maskPrivate(value: unknown, key = ''): unknown {
  if (Array.isArray(value)) return value.map((item) => maskPrivate(item, key));
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, maskPrivate(v, k)]));
  }
  if (typeof value === 'boolean' || value === '' || value === null || value === undefined) return value;
  return PRIVATE_KEY.test(key) || PRIVATE_VALUE.test(String(value)) ? '***' : value;
}

/** Keeps the first eight digits, which identify the model, and hides the rest. */
export function maskImei(imei: unknown): string {
  const text = String(imei);
  return `${text.slice(0, 8)}${'*'.repeat(Math.max(text.length - 8, 0))}`;
}
