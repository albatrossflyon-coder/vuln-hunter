// The scan box password, kept for this browser tab only, so the pages that read
// scan results can send it without asking again.
const KEY = "scan-box-password";

export function savedScanPassword(): string {
  try {
    return window.sessionStorage.getItem(KEY) ?? "";
  } catch {
    return "";
  }
}

export function saveScanPassword(value: string): void {
  try {
    window.sessionStorage.setItem(KEY, value);
  } catch {
    // Storage is blocked: the password is then only known to the scan box.
  }
}

export const PASSWORD_NEEDED = "Type the password in the Scan a repo box on the dashboard first.";
