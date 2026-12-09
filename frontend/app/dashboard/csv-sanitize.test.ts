import { describe, it, expect } from "vitest";

/** Sanitize CSV cell to prevent formula injection: prefix dangerous starters with '​' (zero-width space). */
function sanitizeCsvCell(value: string): string {
  if (!value) return "";
  const s = String(value);
  // Neutralize cells starting with = + - @ or tab/CR by prefixing with zero-width space
  if (/^[=+\-@\t\r]/.test(s)) {
    return "​" + s;
  }
  return s;
}

describe("sanitizeCsvCell", () => {
  it("returns empty string for empty input", () => {
    expect(sanitizeCsvCell("")).toBe("");
    expect(sanitizeCsvCell(undefined as unknown as string)).toBe("");
    expect(sanitizeCsvCell(null as unknown as string)).toBe("");
  });

  it("returns unchanged for normal text", () => {
    expect(sanitizeCsvCell("hello world")).toBe("hello world");
    expect(sanitizeCsvCell("normal text")).toBe("normal text");
    expect(sanitizeCsvCell("123")).toBe("123");
  });

  it("prefixed with zero-width space for = prefix", () => {
    expect(sanitizeCsvCell("=SUM(A1:B1)")).toBe("​=SUM(A1:B1)");
    expect(sanitizeCsvCell("=1+1")).toBe("​=1+1");
  });

  it("prefixed with zero-width space for + prefix", () => {
    expect(sanitizeCsvCell("+123")).toBe("​+123");
    expect(sanitizeCsvCell("+ =test")).toBe("​+ =test");
  });

  it("prefixed with zero-width space for - prefix", () => {
    expect(sanitizeCsvCell("-123")).toBe("​-123");
    expect(sanitizeCsvCell("-cmd")).toBe("​-cmd");
  });

  it("prefixed with zero-width space for @ prefix", () => {
    expect(sanitizeCsvCell("@SUM(A1:B1)")).toBe("​@SUM(A1:B1)");
    expect(sanitizeCsvCell("@test")).toBe("​@test");
  });

  it("prefixed with zero-width space for tab prefix", () => {
    expect(sanitizeCsvCell("\tcell")).toBe("​\tcell");
  });

  it("prefixed with zero-width space for CR prefix", () => {
    expect(sanitizeCsvCell("\rcell")).toBe("​\rcell");
  });

  it("does not prefix when dangerous char is not at start", () => {
    expect(sanitizeCsvCell("value=1")).toBe("value=1");
    expect(sanitizeCsvCell("test+value")).toBe("test+value");
    expect(sanitizeCsvCell("test-value")).toBe("test-value");
    expect(sanitizeCsvCell("test@value")).toBe("test@value");
  });

  it("handles multi-line input correctly", () => {
    expect(sanitizeCsvCell("line1\nline2")).toBe("line1\nline2");
    expect(sanitizeCsvCell("=first\nsecond")).toBe("​=first\nsecond");
  });

  it("zero-width space character is U+200B", () => {
    const result = sanitizeCsvCell("=test");
    expect(result.charCodeAt(0)).toBe(0x200b);
  });
});