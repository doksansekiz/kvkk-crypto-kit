/**
 * Masks IMEI or serial numbers leaving only the trailing 4 characters (e.g. `***********4821`).
 */
export function maskImei(value: string | null | undefined): string {
  const clean = (value ?? "").trim();
  if (clean.length <= 4) return "****";
  return `${"*".repeat(clean.length - 4)}${clean.slice(-4)}`;
}

/**
 * Masks an 11-digit Turkish Identity Number (`TCKN`), keeping first 2 and last 2 digits.
 */
export function maskTckn(value: string | null | undefined): string {
  const digits = (value ?? "").replace(/\D/g, "");
  if (digits.length !== 11) return "***********";
  return `${digits.slice(0, 2)}*******${digits.slice(-2)}`;
}

/**
 * Masks an email address preserving the first character of the local part and domain.
 */
export function maskEmail(value: string | null | undefined): string {
  const clean = (value ?? "").trim();
  const atIdx = clean.indexOf("@");
  if (atIdx <= 0) return "***";
  const local = clean.slice(0, atIdx);
  const domain = clean.slice(atIdx + 1);
  if (!domain) return "***";
  return `${local[0]}${"*".repeat(Math.max(2, local.length - 1))}@${domain}`;
}

/**
 * Masks a phone number leaving country/prefix clues and the last 2 digits.
 */
export function maskPhone(value: string | null | undefined): string {
  const clean = (value ?? "").trim();
  if (clean.length <= 4) return "****";
  return `${clean.slice(0, 2)}${"*".repeat(Math.max(4, clean.length - 4))}${clean.slice(-2)}`;
}

/**
 * Masks a TR IBAN preserving the `TR` prefix + check digits and last 4 characters.
 */
export function maskIban(value: string | null | undefined): string {
  const clean = (value ?? "").replace(/\s+/g, "").toUpperCase();
  if (clean.length < 10) return "****";
  return `${clean.slice(0, 4)}${"*".repeat(clean.length - 8)}${clean.slice(-4)}`;
}
