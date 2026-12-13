import { describe, it, expect } from "vitest";
import { sanitizeCsvCell } from "../lib/csv";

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

  it("prefixes dangerous formula starters with an apostrophe", () => {
    expect(sanitizeCsvCell("=SUM(A1:B1)")).toBe("'=SUM(A1:B1)");
    expect(sanitizeCsvCell("=1+1")).toBe("'=1+1");
  });

  it("prefixes plus starters with an apostrophe", () => {
    expect(sanitizeCsvCell("+123")).toBe("'+123");
    expect(sanitizeCsvCell("+ =test")).toBe("'+ =test");
  });

  it("prefixes minus starters with an apostrophe", () => {
    expect(sanitizeCsvCell("-123")).toBe("'-123");
    expect(sanitizeCsvCell("-cmd")).toBe("'-cmd");
  });

  it("prefixes at-sign starters with an apostrophe", () => {
    expect(sanitizeCsvCell("@SUM(A1:B1)")).toBe("'@SUM(A1:B1)");
    expect(sanitizeCsvCell("@test")).toBe("'@test");
  });

  it("prefixes tab starters with an apostrophe", () => {
    expect(sanitizeCsvCell("\tcell")).toBe("'\tcell");
  });

  it("prefixes carriage-return starters with an apostrophe", () => {
    expect(sanitizeCsvCell("\rcell")).toBe("'\rcell");
  });

  it("does not prefix when dangerous char is not at start", () => {
    expect(sanitizeCsvCell("value=1")).toBe("value=1");
    expect(sanitizeCsvCell("test+value")).toBe("test+value");
    expect(sanitizeCsvCell("test-value")).toBe("test-value");
    expect(sanitizeCsvCell("test@value")).toBe("test@value");
  });

  it("handles multi-line input correctly", () => {
    expect(sanitizeCsvCell("line1\nline2")).toBe("line1\nline2");
    expect(sanitizeCsvCell("=first\nsecond")).toBe("'=first\nsecond");
  });

  it("the leading apostrophe character is U+0027", () => {
    const result = sanitizeCsvCell("=test");
    expect(result.charCodeAt(0)).toBe(0x27);
  });
});
