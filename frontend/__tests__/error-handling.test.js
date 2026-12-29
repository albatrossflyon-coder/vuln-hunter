const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

// Test that the catch block in fetchScanDetails preserves error messages
// by reading the source file and checking the error handling pattern

test("catch block preserves error messages for string errors", () => {
  const code = fs.readFileSync(
    path.join(__dirname, "..", "app", "dashboard", "page.tsx"),
    "utf-8"
  );
  // The fixed code should check for string type before fallback
  const fixedPattern = /setError\(e instanceof Error \? e\.message : typeof e === "string" \? e : "Failed to fetch scan details"\)/;
  const oldPattern = /setError\(e instanceof Error \? e\.message : "Failed to fetch scan details"\)/;
  
  assert.ok(fixedPattern.test(code), "Code should have the fixed error handling pattern");
  assert.ok(!oldPattern.test(code), "Code should not have the old error handling pattern that swallows non-Error exceptions");
});

test("catch block handles different error types correctly", () => {
  // Simulate the fixed catch block behavior
  function simulateCatch(e) {
    return e instanceof Error ? e.message : typeof e === "string" ? e : "Failed to fetch scan details";
  }
  
  // Test with Error instance
  const err = new Error("actual error message");
  assert.strictEqual(simulateCatch(err), "actual error message", "Error instances should show message");
  
  // Test with string error
  assert.strictEqual(simulateCatch("string error"), "string error", "String errors should be preserved");
  
  // Test with non-Error/non-string
  assert.strictEqual(simulateCatch({}), "Failed to fetch scan details", "Non-error/non-string should show generic message");
});
