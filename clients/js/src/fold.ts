// Address case folding, shared by contact.ts and client.ts and not part of
// the package's API.

/**
 * asciiLower lowers A to Z and nothing else, as the relay compares
 * addresses. Unicode folding would turn U+0130 into i and U+212A KELVIN SIGN
 * into k, and so name another mailbox.
 */
export function asciiLower(s: string): string {
  return s.replace(/[A-Z]+/g, (c) => c.toLowerCase());
}
