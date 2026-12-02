import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "./App";

const mockStatus = {
  deployment: "home",
  mode: "single-host-compose",
  phase: "applied",
  databaseEngine: "sqlite",
  healthy: true,
  policy: "verified",
  lanListener: "verified",
  https: "verified",
  dns: "verified",
  localCA: "present",
  backup: "verified encrypted snapshot; restore not verified",
  endToEndRestore: "unverified",
  aggregateMemoryClaimed: false,
  hardwareHA: "unsupported",
  services: {
    vault: { Service: "vault", State: "running", Health: "healthy" },
    proxy: { Service: "proxy", State: "running", Health: "" },
  },
};

describe("VaultOps Dashboard", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("shows login form when unauthenticated and hides operator controls from viewer", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/api/v1/auth/session") {
        return new Response(JSON.stringify({ error: "authentication required" }), { status: 401 });
      }
      if (url === "/api/v1/auth/login") {
        return new Response(
          JSON.stringify({ username: "viewer1", role: "viewer", csrfToken: "csrf-1" }),
          { status: 200 },
        );
      }
      if (url === "/api/v1/doctor") {
        return new Response(JSON.stringify(mockStatus), { status: 200 });
      }
      if (url === "/api/v1/access") {
        return new Response(
          JSON.stringify({
            state: "disabled",
            desired: "disabled",
            originFence: "closed",
            connector: "stopped",
            externalCheck: "unverified",
            updatedAt: "2026-12-01T00:00:00Z",
          }),
          { status: 200 },
        );
      }
      return new Response("{}", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);

    expect(
      await screen.findByRole("heading", { name: /VaultOps Local Console/i }),
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Username"), { target: { value: "viewer1" } });
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "viewer-password-123" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Sign in/i }));

    expect(await screen.findByText("Deployment Overview")).toBeInTheDocument();
    expect(screen.getByText("unsupported")).toBeInTheDocument();
    expect(screen.getByText("unverified")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Remote Access" }));
    await waitFor(() =>
      expect(screen.getByText("Remote Access & Origin Fence")).toBeInTheDocument(),
    );
    expect(screen.queryByRole("button", { name: "Emergency Lockdown" })).not.toBeInTheDocument();
  });

  it("enforces unlock confirmation phrase for admin", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/api/v1/auth/session") {
        return new Response(
          JSON.stringify({ username: "admin1", role: "admin", csrfToken: "csrf-admin" }),
          { status: 200 },
        );
      }
      if (url === "/api/v1/doctor") {
        return new Response(JSON.stringify(mockStatus), { status: 200 });
      }
      if (url === "/api/v1/access") {
        return new Response(
          JSON.stringify({
            state: "lockdown",
            desired: "lockdown",
            originFence: "closed",
            connector: "stopped",
            externalCheck: "unverified",
            updatedAt: "2026-12-01T00:00:00Z",
          }),
          { status: 200 },
        );
      }
      return new Response("{}", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);

    fireEvent.click(await screen.findByRole("button", { name: "Remote Access" }));
    const unlockBtn = await screen.findByRole("button", { name: "Unlock to Disabled" });
    expect(unlockBtn).toBeDisabled();

    fireEvent.change(screen.getByLabelText("Unlock confirmation phrase"), {
      target: { value: "unlock-vaultops-remote-access" },
    });
    expect(unlockBtn).toBeEnabled();
  });

  it("renders step-by-step Bitwarden DNS, CA, and client setup guide", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/api/v1/auth/session") {
        return new Response(
          JSON.stringify({ username: "viewer1", role: "viewer", csrfToken: "csrf-v" }),
          { status: 200 },
        );
      }
      if (url === "/api/v1/doctor") {
        return new Response(JSON.stringify(mockStatus), { status: 200 });
      }
      if (url === "/api/v1/client-setup") {
        return new Response(
          JSON.stringify({
            deployment: "home",
            deployed: true,
            hostname: "home.home.arpa",
            vaultURL: "https://home.home.arpa",
            lanAddress: "192.168.1.50",
            remoteEnabled: false,
            caPresent: true,
            caSHA256: "AA:BB:CC",
            enrollment: { active: false },
          }),
          { status: 200 },
        );
      }
      return new Response("{}", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);

    fireEvent.click(await screen.findByRole("button", { name: "Bitwarden Setup" }));
    expect(
      await screen.findByText("Step 1: Resolve Your Local Vault Hostname"),
    ).toBeInTheDocument();
    expect(screen.getByText(/AA:BB:CC/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open Bitwarden Web Vault" })).toHaveAttribute(
      "href",
      "https://home.home.arpa",
    );
  });
});
