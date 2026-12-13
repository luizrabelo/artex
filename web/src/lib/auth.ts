// Legacy storage key from the pre-HttpOnly session design. New sessions live
// only in the server-set HttpOnly cookie; this key is referenced solely to
// clean up localStorage entries left behind by older builds.
const TOKEN_KEY = "artex_token";

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

export const auth = {
  // The real session token is HttpOnly and intentionally unreadable from
  // JavaScript. The only "token" exposed here is the mock demo sentinel.
  getToken(): string | null {
    if (typeof window === "undefined") return null;
    return process.env.NEXT_PUBLIC_MOCK === "1" ? "mock-demo" : null;
  },

  // Deprecated: sessions are established by the server's HttpOnly cookie on
  // login/init/change-password. Kept as a legacy-cleanup no-op so older
  // callers cannot accidentally persist a bearer token in web storage again.
  setToken(_token: string): void {
    if (typeof window !== "undefined") this.clearToken();
  },

  clearToken(): void {
    if (typeof window === "undefined") return;
    localStorage.removeItem(TOKEN_KEY);
    // Deletes only a legacy JS-readable cookie; the HttpOnly session cookie is
    // cleared by the server (logout / 401 responses).
    const secure = window.location.protocol === "https:" ? "; Secure" : "";
    document.cookie = `${TOKEN_KEY}=; path=/; max-age=0${secure}`;
  },

  // Revoke the current session on the server (previously a copied token
  // remained valid after client-only logout), then always clear the
  // local credential so a network failure cannot trap the operator in the app.
  async logout(): Promise<void> {
    try {
      if (process.env.NEXT_PUBLIC_MOCK !== "1") {
        // The HttpOnly cookie rides along same-origin and is revoked and
        // cleared by the server.
        await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" });
      }
    } catch {
      // Best effort only: local cleanup below is unconditional.
    } finally {
      this.clearToken();
    }
  },

  // The deployment has a single fixed operator (ARTEX); with the session token
  // HttpOnly there is no safe client-side payload to read a name from.
  getCurrentUser(): CurrentUser | null {
    if (typeof window === "undefined") return null;
    return { id: "1", name: "ARTEX", username: "ARTEX", email: "", avatar: "", role: "operator" };
  },
};
