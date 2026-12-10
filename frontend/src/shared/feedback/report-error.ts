export function reportError(heading: string, error: unknown) {
  window.exitflowFeedback?.toast(heading, error instanceof Error ? error.message : String(error), true, 9000);
}
