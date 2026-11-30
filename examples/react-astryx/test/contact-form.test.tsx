import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import App from "../src/App";

afterEach(cleanup);

function backend(code: number, body: unknown, seen: Request[] = []): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    seen.push(new Request(input, init));
    return new Response(JSON.stringify(body), { status: code, headers: { "Content-Type": "application/json" } });
  }) as typeof fetch;
}

function fill(label: string, value: string) {
  fireEvent.change(screen.getByLabelText(label, { exact: false }), { target: { value } });
}

const endpoint = "http://localhost/api/contact";

describe("Astryx contact form", () => {
  it("renders the Astryx fields", () => {
    render(<App endpoint={endpoint} fetcher={backend(200, { ok: true, status: "forwarded" })} />);
    expect(screen.getByRole("heading", { name: "Contact support" })).toBeTruthy();
    for (const l of ["Name", "Email", "Subject", "Message"]) expect(screen.getByLabelText(l, { exact: false })).toBeTruthy();
  });

  it("shows field errors and sends nothing when the form is empty", async () => {
    const seen: Request[] = [];
    render(<App endpoint={endpoint} fetcher={backend(200, { ok: true, status: "forwarded" }, seen)} />);
    fireEvent.click(screen.getByRole("button", { name: "Send message" }));
    await waitFor(() => expect(screen.getByText("Please enter your name.")).toBeTruthy());
    expect(screen.getByText("Please enter your email address.")).toBeTruthy();
    expect(screen.getByText("Please write a message.")).toBeTruthy();
    expect(seen).toHaveLength(0);
  });

  it("posts JSON to the backend and shows success", async () => {
    const seen: Request[] = [];
    render(<App endpoint={endpoint} fetcher={backend(200, { ok: true, status: "forwarded" }, seen)} />);
    fill("Name", "Jane");
    fill("Email", "jane@customer.example");
    fill("Subject", "Billing");
    fill("Message", "Hello there");
    fireEvent.click(screen.getByRole("button", { name: "Send message" }));
    await waitFor(() => expect(screen.getByText("Thanks, your message is on its way.")).toBeTruthy());
    expect(seen).toHaveLength(1);
    const body = await seen[0]!.json();
    expect(body).toMatchObject({ name: "Jane", email: "jane@customer.example", subject: "Billing", message: "Hello there" });
    // Nothing secret leaves the browser: no signature headers, only the form.
    expect(seen[0]!.headers.get("x-aliaszero-signature")).toBeNull();
  });

  it("shows the backend's error", async () => {
    render(<App endpoint={endpoint} fetcher={backend(502, { ok: false, error: "Your message could not be sent right now. Please try again later." })} />);
    fill("Name", "Jane");
    fill("Email", "jane@customer.example");
    fill("Message", "Hello");
    fireEvent.click(screen.getByRole("button", { name: "Send message" }));
    await waitFor(() => expect(screen.getByText("Your message was not sent.")).toBeTruthy());
    expect(screen.getByText("Your message could not be sent right now. Please try again later.")).toBeTruthy();
  });

  it("says the outcome to screen readers through a live region", async () => {
    render(<App endpoint={endpoint} fetcher={backend(200, { ok: true, status: "forwarded" })} />);
    fireEvent.click(screen.getByRole("button", { name: "Send message" }));
    await waitFor(() => expect(liveText("assertive")).toContain("Please enter your name."));
    fill("Name", "Jane");
    fill("Email", "jane@customer.example");
    fill("Message", "Hello");
    fireEvent.click(screen.getByRole("button", { name: "Send message" }));
    await waitFor(() => expect(liveText("polite")).toContain("Thanks, your message is on its way."));
  });

  it("says a backend error to screen readers at once", async () => {
    render(<App endpoint={endpoint} fetcher={backend(502, { ok: false, error: "Please try again later." })} />);
    fill("Name", "Jane");
    fill("Email", "jane@customer.example");
    fill("Message", "Hello");
    fireEvent.click(screen.getByRole("button", { name: "Send message" }));
    await waitFor(() => expect(liveText("assertive")).toContain("Your message was not sent. Please try again later."));
  });

  it("marks a field with an error as invalid and points it at the error text", async () => {
    render(<App endpoint={endpoint} fetcher={backend(200, { ok: true, status: "forwarded" })} />);
    fireEvent.click(screen.getByRole("button", { name: "Send message" }));
    await waitFor(() => expect(screen.getByText("Please enter your name.")).toBeTruthy());
    const name = screen.getByLabelText("Name", { exact: false });
    expect(name.getAttribute("aria-invalid")).toBe("true");
    expect(document.getElementById(name.getAttribute("aria-describedby")!)?.textContent).toBe("Please enter your name.");
  });
});

function liveText(politeness: "polite" | "assertive"): string {
  return [...document.querySelectorAll(`[aria-live="${politeness}"]`)].map((n) => n.textContent ?? "").join(" ");
}
