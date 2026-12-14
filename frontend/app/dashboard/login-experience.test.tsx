import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import LoginExperience from "./login-experience";

const { apiMock, storeTokenMock } = vi.hoisted(() => ({ apiMock: vi.fn(), storeTokenMock: vi.fn() }));
vi.mock("../lib/api", () => ({ api: apiMock }));
vi.mock("../lib/auth-token", () => ({ storeAuthToken: storeTokenMock }));

function fillLogin(username = "admin", password = "correct-horse-battery") {
  fireEvent.change(screen.getByLabelText("Username"), { target: { value: username } });
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: password } });
}

describe("VULNEX login and first-run setup", () => {
  beforeEach(() => {
    apiMock.mockReset();
    storeTokenMock.mockReset();
  });

  it("validates credentials before sending a request", async () => {
    render(<LoginExperience />);
    fillLogin("ab", "short");
    fireEvent.click(screen.getByRole("button", { name: "Sign in securely" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Username must contain 3 to 64 characters.");
    expect(apiMock).not.toHaveBeenCalled();
  });

  it("allows an existing short password to reach authentication", async () => {
    apiMock.mockResolvedValue({ access_token: "legacy-session-token" });
    render(<LoginExperience />);
    fillLogin("admin", "old-pass");
    fireEvent.click(screen.getByRole("button", { name: "Sign in securely" }));

    await waitFor(() => expect(apiMock).toHaveBeenCalledWith("/auth/login", "", expect.objectContaining({
      method: "POST",
      body: JSON.stringify({ username: "admin", password: "old-pass" }),
    })));
    expect(storeTokenMock).toHaveBeenCalledWith("legacy-session-token");
  });

  it("toggles password visibility accessibly", () => {
    render(<LoginExperience />);
    const password = screen.getByLabelText("Password") as HTMLInputElement;
    expect(password.type).toBe("password");
    fireEvent.click(screen.getByRole("button", { name: "Show password" }));
    expect(password.type).toBe("text");
    expect(screen.getByRole("button", { name: "Hide password" })).toHaveAttribute("aria-pressed", "true");
  });

  it("keeps submission pending and prevents duplicate requests", async () => {
    let resolveLogin!: (value: { access_token: string }) => void;
    apiMock.mockImplementation(() => new Promise((resolve) => { resolveLogin = resolve; }));
    render(<LoginExperience />);
    fillLogin();
    const submit = screen.getByRole("button", { name: "Sign in securely" }) as HTMLButtonElement;
    fireEvent.click(submit);
    await waitFor(() => expect(submit.disabled).toBe(true));
    fireEvent.submit(submit.closest("form")!);
    expect(apiMock).toHaveBeenCalledTimes(1);
    resolveLogin({ access_token: "test-session-token" });
    await waitFor(() => expect(storeTokenMock).toHaveBeenCalledWith("test-session-token"));
  });

  it("shows a generic invalid-credentials message", async () => {
    const { ApiError } = await import("../lib/auth-errors");
    apiMock.mockRejectedValue(new ApiError("Invalid credentials", 401));
    render(<LoginExperience />);
    fillLogin();
    fireEvent.click(screen.getByRole("button", { name: "Sign in securely" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Invalid username or password.");
    expect(screen.getByLabelText("Username")).toHaveAttribute("aria-invalid", "false");
    expect(screen.getByLabelText("Password")).toHaveAttribute("aria-invalid", "false");
    expect(storeTokenMock).not.toHaveBeenCalled();
  });

  it("returns to sign in automatically when first-run setup is already complete", async () => {
    const { ApiError } = await import("../lib/auth-errors");
    apiMock.mockRejectedValue(new ApiError("Already bootstrapped", 409));
    render(<LoginExperience />);
    fireEvent.click(screen.getByRole("button", { name: "Set up administrator" }));
    fillLogin("Heena", "Cobalt-River-Kite-2026!");
    fireEvent.change(screen.getByLabelText("Confirm password"), { target: { value: "Cobalt-River-Kite-2026!" } });
    fireEvent.click(screen.getByRole("button", { name: "Create administrator" }));

    expect(await screen.findByRole("heading", { name: "Welcome back" })).toBeInTheDocument();
    expect(await screen.findByRole("status")).toHaveTextContent("Administrator setup is already complete.");
    expect(screen.getByRole("button", { name: "Sign in securely" })).toBeInTheDocument();
    expect(screen.getByLabelText("Username")).toHaveValue("");
    expect(screen.getByLabelText("Password")).toHaveValue("");
    expect(screen.getByLabelText("Username")).toHaveAttribute("aria-invalid", "false");
    expect(apiMock).toHaveBeenCalledTimes(1);
    expect(apiMock).toHaveBeenCalledWith("/auth/bootstrap", "", expect.any(Object));
  });

  it("shows backend lockout feedback from HTTP 429", async () => {
    const { ApiError } = await import("../lib/auth-errors");
    apiMock.mockRejectedValue(new ApiError("locked", 429, 24));
    render(<LoginExperience />);
    fillLogin();
    fireEvent.click(screen.getByRole("button", { name: "Sign in securely" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Login temporarily locked. Try again in about 24 seconds.");
  });

  it("explains an unavailable backend without exposing transport details", async () => {
    apiMock.mockRejectedValue(new TypeError("Failed to fetch"));
    render(<LoginExperience />);
    fillLogin();
    fireEvent.click(screen.getByRole("button", { name: "Sign in securely" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Backend unavailable.");
    expect(screen.queryByText("Failed to fetch")).not.toBeInTheDocument();
  });

  it("shows an expired-session message passed from dashboard recovery", () => {
    render(<LoginExperience sessionError="Your session expired. Please sign in again." />);
    expect(screen.getByRole("alert")).toHaveTextContent("Your session expired. Please sign in again.");
  });

  it("stores the returned session after successful authentication", async () => {
    apiMock.mockResolvedValue({ access_token: "server-issued-token" });
    render(<LoginExperience />);
    fillLogin(" ADMIN ");
    fireEvent.click(screen.getByRole("button", { name: "Sign in securely" }));
    await waitFor(() => expect(storeTokenMock).toHaveBeenCalledWith("server-issued-token"));
    expect(apiMock).toHaveBeenCalledWith("/auth/login", "", {
      method: "POST",
      body: JSON.stringify({ username: "ADMIN", password: "correct-horse-battery" }),
    });
  });

  it("validates confirmation and submits first-run setup then logs in", async () => {
    apiMock.mockResolvedValueOnce({ ok: true }).mockResolvedValueOnce({ access_token: "new-admin-token" });
    render(<LoginExperience />);
    fireEvent.click(screen.getByRole("button", { name: "Set up administrator" }));
    fillLogin("operator", "Blue-River-Secure-2026!");
    fireEvent.change(screen.getByLabelText("Confirm password"), { target: { value: "different-password" } });
    fireEvent.click(screen.getByRole("button", { name: "Create administrator" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The passwords do not match.");
    expect(apiMock).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText("Confirm password"), { target: { value: "Blue-River-Secure-2026!" } });
    fireEvent.click(screen.getByRole("button", { name: "Create administrator" }));
    await waitFor(() => expect(storeTokenMock).toHaveBeenCalledWith("new-admin-token"));
    expect(apiMock).toHaveBeenNthCalledWith(1, "/auth/bootstrap", "", {
      method: "POST",
      body: JSON.stringify({ username: "operator", password: "Blue-River-Secure-2026!" }),
    });
    expect(apiMock).toHaveBeenNthCalledWith(2, "/auth/login", "", {
      method: "POST",
      body: JSON.stringify({ username: "operator", password: "Blue-River-Secure-2026!" }),
    });
  });
});
