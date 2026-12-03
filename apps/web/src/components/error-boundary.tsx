import { Component, type ErrorInfo, type ReactNode } from "react";
import { EmptyState } from "./ui/empty-state/empty-state";
import { Button } from "./ui/button/button";

/** Recovery screen rendered by both the root React ErrorBoundary and TanStack Router's errorComponent. */
export function ErrorFallback({ onReset }: { onReset?: () => void }) {
  return (
    <main>
      <EmptyState
        role="alert"
        titleAs="h1"
        title="Something went wrong"
        description="An unexpected error interrupted this page. Try again, or return home."
        action={
          <>
            {onReset && <Button onClick={onReset}>Try again</Button>}
            <Button variant="secondary" render={<a href="/home" />}>Return home</Button>
          </>
        }
      />
    </main>
  );
}

type ErrorBoundaryProps = { children: ReactNode; resetKey?: string; onError?: (error: Error, info: ErrorInfo) => void };
type ErrorBoundaryState = { hasError: boolean; resetKey?: string };

/** Root React error boundary so uncaught render errors show a recovery screen instead of a blank page. */
export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  override state: ErrorBoundaryState = { hasError: false, resetKey: this.props.resetKey };
  static getDerivedStateFromError(): Partial<ErrorBoundaryState> { return { hasError: true }; }
  static getDerivedStateFromProps(props: ErrorBoundaryProps, state: ErrorBoundaryState): Partial<ErrorBoundaryState> | null {
    return props.resetKey !== state.resetKey ? { hasError: false, resetKey: props.resetKey } : null;
  }
  override componentDidCatch(error: Error, info: ErrorInfo) { this.props.onError?.(error, info); }
  reset = () => { this.setState({ hasError: false }); };
  override render() {
    return this.state.hasError ? <ErrorFallback onReset={this.reset} /> : this.props.children;
  }
}
