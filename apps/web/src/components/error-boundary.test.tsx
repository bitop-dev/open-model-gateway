// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createMemoryHistory, createRootRoute, createRoute, createRouter, Outlet, RouterProvider } from "@tanstack/react-router";
import { ErrorBoundary } from "./error-boundary";
import { DashboardError, dashboardRouteTree, router } from "../router";

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

describe("ErrorBoundary and router errorComponent", () => {
  it("catches uncaught render errors and lets the user recover", async () => {
    const user = userEvent.setup();
    vi.spyOn(console, "error").mockImplementation(() => {});
    let shouldThrow = true;
    function Flaky() {
      if (shouldThrow) throw new Error("unexpected render crash");
      return <p>Recovered content</p>;
    }
    render(<ErrorBoundary><Flaky /></ErrorBoundary>);
    expect(screen.getByRole("alert")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Something went wrong", level: 1 })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Return home" }).getAttribute("href")).toBe("/home");
    expect(screen.queryByText(/unexpected render crash/)).toBeNull();
    shouldThrow = false;
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Recovered content")).toBeTruthy();
  });

  it("configures TanStack Router with DashboardError as its errorComponent", async () => {
    expect(dashboardRouteTree.options.errorComponent).toBe(DashboardError);
    expect(router.options.defaultErrorComponent).toBe(DashboardError);

    const user = userEvent.setup();
    vi.spyOn(console, "error").mockImplementation(() => {});
    let shouldThrow = true;
    function BoomRoute() {
      if (shouldThrow) throw new RangeError("Invalid time value");
      return <p>Route recovered</p>;
    }
    const root = createRootRoute({ component: Outlet, errorComponent: DashboardError });
    const child = createRoute({ getParentRoute: () => root, path: "/boom", component: BoomRoute });
    const testRouter = createRouter({
      routeTree: root.addChildren([child]),
      defaultErrorComponent: DashboardError,
      history: createMemoryHistory({ initialEntries: ["/boom"] }),
    });
    await testRouter.load();
    render(<RouterProvider router={testRouter} />);
    expect(await screen.findByRole("heading", { name: "Something went wrong", level: 1 })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Return home" }).getAttribute("href")).toBe("/home");
    expect(screen.queryByText(/Invalid time value/)).toBeNull();
    shouldThrow = false;
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Route recovered")).toBeTruthy();
  });

  it("recovers from a failing route loader when the user clicks Try again", async () => {
    const user = userEvent.setup();
    vi.spyOn(console, "error").mockImplementation(() => {});
    let attempts = 0;
    const root = createRootRoute({ component: Outlet, errorComponent: DashboardError });
    const child = createRoute({
      getParentRoute: () => root,
      path: "/chunk",
      loader: () => {
        attempts += 1;
        if (attempts === 1) return Promise.reject(new Error("chunk failed"));
        return Promise.resolve();
      },
      component: () => <p>Chunk loaded</p>,
    });
    const testRouter = createRouter({
      routeTree: root.addChildren([child]),
      defaultErrorComponent: DashboardError,
      history: createMemoryHistory({ initialEntries: ["/chunk"] }),
    });
    await testRouter.load();
    render(<RouterProvider router={testRouter} />);
    expect(await screen.findByRole("heading", { name: "Something went wrong", level: 1 })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Chunk loaded")).toBeTruthy();
    expect(attempts).toBe(2);
  });
});
