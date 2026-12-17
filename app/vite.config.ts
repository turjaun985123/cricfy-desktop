import { defineConfig } from "vite";

// Vite config tuned for Tauri 2: fixed dev port (matches devUrl in
// tauri.conf.json) and no screen clearing so Rust compiler output stays visible.
export default defineConfig({
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
  },
  envPrefix: ["VITE_", "TAURI_ENV_*"],
  build: {
    target: "es2021",
    minify: "esbuild",
    sourcemap: false,
  },
});
