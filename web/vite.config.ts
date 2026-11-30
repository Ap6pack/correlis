import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The API serves the built app at /app; in development, Vite proxies API and
// sign-in calls to a local `make run` so session cookies stay same-origin.
const api = process.env.CORRELIS_API_URL ?? "http://localhost:8080";

export default defineConfig({
  base: "/app/",
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": api,
      "/auth": api,
    },
  },
  build: {
    outDir: "dist",
    sourcemap: false,
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test-setup.ts"],
  },
});
