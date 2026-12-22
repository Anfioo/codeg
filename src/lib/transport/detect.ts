export type TransportEnvironment = "tauri" | "web"

/**
 * True when the page runs inside a Tauri child webview owned by another
 * desktop shell (WingHarness) rather than in Codeg's own desktop window.
 *
 * Tauri defines `__TAURI_INTERNALS__` on every webview it creates, child
 * webviews included, and it does so before any page script runs. That marker
 * therefore cannot tell Codeg's own window apart from a webview embedded in a
 * different app, so the embedding host sets `__CODEG_EMBEDDED__` during its own
 * `initialization_script`. Such a page has no access to Codeg's commands and
 * must talk to codeg-server over HTTP, exactly like the browser build.
 */
function isEmbeddedHost(): boolean {
  return (
    typeof window !== "undefined" &&
    (window as unknown as { __CODEG_EMBEDDED__?: unknown })
      .__CODEG_EMBEDDED__ === true
  )
}

/**
 * Inside the Codeg mobile app (iOS / Android), which shows this computer's
 * own pages in its WebView through a loopback proxy. The app marks every
 * page before its scripts run (`__CODEG_MOBILE__`). Tauri also puts its own
 * globals into such a page, but the page is a remote origin there with no
 * IPC: it talks to this computer over HTTP like a browser.
 */
export function isNativeShell(): boolean {
  return typeof window !== "undefined" && "__CODEG_MOBILE__" in window
}

/**
 * Where the mobile app's enter page notes how it reaches this computer
 * (`codeg-mobile-core`'s `ROUTE_STORAGE_KEY`): `"direct"` or `"relay"`.
 */
const NATIVE_ROUTE_KEY = "codeg:native-route"

/** In the mobile app, reaching this computer through a relay. */
export function isNativeRelayRoute(): boolean {
  if (!isNativeShell()) return false
  try {
    return window.sessionStorage.getItem(NATIVE_ROUTE_KEY) === "relay"
  } catch {
    return false
  }
}

/** The desktop app's own window, where Tauri's IPC reaches the backend. */
export function isTauriRuntime(): boolean {
  return (
    typeof window !== "undefined" &&
    "__TAURI_INTERNALS__" in window &&
    !isNativeShell() &&
    !isEmbeddedHost()
  )
}

export function detectEnvironment(): TransportEnvironment {
  return isTauriRuntime() ? "tauri" : "web"
}
