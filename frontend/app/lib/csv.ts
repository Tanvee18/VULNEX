/** Sanitize CSV cell to prevent formula injection: prefix dangerous starters with leading single quote (OWASP recommended). */
export function sanitizeCsvCell(value: string): string {
  if (!value) return "";
  const s = String(value);
  // Neutralize cells starting with = + - @ or tab/CR by prefixing with single quote
  if (/^[=+\-@\t\r]/.test(s)) {
    return "'" + s;
  }
  return s;
}