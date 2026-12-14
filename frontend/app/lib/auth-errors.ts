export class ApiError extends Error {
  constructor(message: string, readonly status: number, readonly retryAfter?: number) {
    super(message);
    this.name = "ApiError";
  }
}

export function loginErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 401) return "Invalid username or password.";
    if (error.status === 429) {
      return error.retryAfter
        ? `Login temporarily locked. Try again in about ${error.retryAfter} seconds.`
        : "Login temporarily locked. Try again shortly.";
    }
    if (error.status === 422) return "Check the username and password requirements and try again.";
  }
  if (error instanceof TypeError) return "Backend unavailable. Check that the VULNEX API is running and try again.";
  return "Sign-in failed. Please try again.";
}

export function sessionErrorMessage(error: unknown): string {
  if (error instanceof ApiError && error.status === 401) return "Your session expired. Please sign in again.";
  if (error instanceof TypeError) return "Backend unavailable. Your session is still saved; try again when the API is reachable.";
  return "Could not refresh your session. Please try again.";
}
