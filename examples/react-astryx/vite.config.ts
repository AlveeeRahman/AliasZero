/// <reference types="vitest/config" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In development, /api goes to the Node example server (examples/node), which
// holds ALIASZERO_SECRET. The browser never sees the secret.
export default defineConfig({
  plugins: [react()],
  server: { proxy: { "/api": "http://127.0.0.1:3000" } },
  test: {
    environment: "jsdom",
    include: ["test/**/*.test.tsx"],
    css: true,
  },
});
