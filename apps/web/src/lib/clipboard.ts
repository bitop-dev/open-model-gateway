/**
 * Writes a one-time secret to the clipboard only while the disclosure dialog is
 * still live (neither closed, retired nor superseded by another generation).
 */
export async function copyGuardedSecret(
  secret: string | undefined,
  isLive: () => boolean,
): Promise<"copied" | "failed" | "stale"> {
  if (!secret || !isLive()) return "stale";
  try {
    await navigator.clipboard.writeText(secret);
    return isLive() ? "copied" : "stale";
  } catch {
    return isLive() ? "failed" : "stale";
  }
}
