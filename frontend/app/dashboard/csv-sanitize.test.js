/** Sanitize CSV cell to prevent formula injection: prefix dangerous starters with leading single quote (OWASP recommended). */
function sanitizeCsvCell(value) {
  if (!value) return "";
  const s = String(value);
  // Neutralize cells starting with = + - @ or tab/CR by prefixing with single quote
  if (/^[=+\-@\t\r]/.test(s)) {
    return "'" + s;
  }
  return s;
}

function assertEqual(actual, expected, message) {
  if (actual !== expected) {
    console.error(`FAIL: ${message}`);
    console.error(`  Expected: "${expected}"`);
    console.error(`  Actual:   "${actual}"`);
    process.exitCode = 1;
  } else {
    console.log(`PASS: ${message}`);
  }
}

function runTests() {
  console.log("Running CSV sanitization tests...\n");

  // Empty/undefined/null
  assertEqual(sanitizeCsvCell(""), "", "returns empty string for empty input");
  assertEqual(sanitizeCsvCell(undefined), "", "returns empty string for undefined");
  assertEqual(sanitizeCsvCell(null), "", "returns empty string for null");

  // Normal text
  assertEqual(sanitizeCsvCell("hello world"), "hello world", "unchanged for normal text");
  assertEqual(sanitizeCsvCell("normal text"), "normal text", "unchanged for normal text");
  assertEqual(sanitizeCsvCell("123"), "123", "unchanged for numbers");

  // = prefix
  assertEqual(sanitizeCsvCell("=SUM(A1:B1)"), "'=SUM(A1:B1)", "prefixed for = formula");
  assertEqual(sanitizeCsvCell("=1+1"), "'=1+1", "prefixed for = formula simple");

  // + prefix
  assertEqual(sanitizeCsvCell("+123"), "'+123", "prefixed for + prefix");
  assertEqual(sanitizeCsvCell("+ =test"), "'+ =test", "prefixed for + with formula");

  // - prefix
  assertEqual(sanitizeCsvCell("-123"), "'-123", "prefixed for - prefix");
  assertEqual(sanitizeCsvCell("-cmd"), "'-cmd", "prefixed for - command");

  // @ prefix
  assertEqual(sanitizeCsvCell("@SUM(A1:B1)"), "'@SUM(A1:B1)", "prefixed for @ prefix");
  assertEqual(sanitizeCsvCell("@test"), "'@test", "prefixed for @ prefix simple");

  // tab prefix
  assertEqual(sanitizeCsvCell("\tcell"), "'\tcell", "prefixed for tab prefix");

  // CR prefix
  assertEqual(sanitizeCsvCell("\rcell"), "'\rcell", "prefixed for CR prefix");

  // Not at start - should not prefix
  assertEqual(sanitizeCsvCell("value=1"), "value=1", "not prefixed when = not at start");
  assertEqual(sanitizeCsvCell("test+value"), "test+value", "not prefixed when + not at start");
  assertEqual(sanitizeCsvCell("test-value"), "test-value", "not prefixed when - not at start");
  assertEqual(sanitizeCsvCell("test@value"), "test@value", "not prefixed when @ not at start");

  // Multi-line
  assertEqual(sanitizeCsvCell("line1\nline2"), "line1\nline2", "unchanged for multi-line");
  assertEqual(sanitizeCsvCell("=first\nsecond"), "'=first\nsecond", "prefixed for = at start of multi-line");

  // Leading single quote character is U+0027
  const result = sanitizeCsvCell("=test");
  assertEqual(result.charCodeAt(0), 0x27, "leading single quote is U+0027");

  console.log("\nAll tests completed.");
}

runTests();