import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Tauri expects a fixed dev port and TAURI_ENV_* variables; the build
// target stays within what WebKitGTK / WKWebView / WebView2 all support.
export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  envPrefix: ["VITE_", "TAURI_ENV_*"],
  server: { port: 1420, strictPort: true },
  build: { target: ["es2021", "safari13"], sourcemap: false },
});
