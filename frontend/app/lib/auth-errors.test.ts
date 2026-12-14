import { describe, expect, it } from "vitest";
import { ApiError, loginErrorMessage, sessionErrorMessage } from "./auth-errors";

describe("authentication error messages", () => {
  it("does not reveal whether the username exists after a 401", () => {
    expect(loginErrorMessage(new ApiError("Invalid credentials", 401))).toBe("Invalid username or password.");
  });

  it("uses Retry-After for a 429 response", () => {
    expect(loginErrorMessage(new ApiError("Too many failed logins", 429, 37))).toBe(
      "Login temporarily locked. Try again in about 37 seconds.",
    );
  });

  it("describes an unreachable backend without exposing fetch details", () => {
    expect(loginErrorMessage(new TypeError("Failed to fetch"))).toBe(
      "Backend unavailable. Check that the VULNEX API is running and try again.",
    );
  });

  it("distinguishes an expired authenticated session", () => {
    expect(sessionErrorMessage(new ApiError("Invalid token", 401))).toBe(
      "Your session expired. Please sign in again.",
    );
  });
});
