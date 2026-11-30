// A React hook for a contact form that reaches AliasZero through your own
// backend. It holds no secret: it posts JSON to `endpoint` (for example
// "/api/contact"), and the backend signs the message with ALIASZERO_SECRET.

import { useCallback, useRef, useState } from "react";
import { submitContact, type ContactErrors, type ContactInput } from "@aliaszero/client/browser";

export type ContactState = "idle" | "sending" | "sent" | "error";

export function useAliasZeroContact(endpoint: string, opts: { fetch?: typeof fetch } = {}) {
  const [state, setState] = useState<ContactState>("idle");
  const [errors, setErrors] = useState<ContactErrors>({});
  const [error, setError] = useState<string | undefined>();
  const inFlight = useRef<AbortController | null>(null);

  const submit = useCallback(
    async (input: ContactInput): Promise<boolean> => {
      inFlight.current?.abort();
      const ctl = new AbortController();
      inFlight.current = ctl;
      setState("sending");
      setErrors({});
      setError(undefined);
      const r = await submitContact(endpoint, input, { fetch: opts.fetch, signal: ctl.signal });
      if (ctl.signal.aborted) return false;
      if (r.ok) {
        setState("sent");
        return true;
      }
      setErrors(r.errors ?? {});
      setError(r.error);
      setState("error");
      return false;
    },
    [endpoint, opts.fetch],
  );

  const reset = useCallback(() => {
    inFlight.current?.abort();
    setState("idle");
    setErrors({});
    setError(undefined);
  }, []);

  return { state, errors, error, submit, reset, isSending: state === "sending" };
}
