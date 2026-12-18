import { defineConfig, type PluginOption } from "vite";
import react from "@vitejs/plugin-react";

// Modes:
//   npm run dev        -> mode "mock": every /api call is answered by web/mock (no backend needed)
//   npm run dev:proxy  -> mode "proxy": /api is forwarded to PW_BACKEND (default http://127.0.0.1:8000)
//   npm run build      -> production bundle in web/dist (the mock is never imported here)
export default defineConfig(async ({ command, mode }) => {
  const plugins: PluginOption[] = [react()];
  if (command === "serve" && mode === "mock") {
    const { mockApi } = await import("./mock/plugin.ts");
    plugins.push(mockApi());
  }
  const backend = process.env.PW_BACKEND ?? "http://127.0.0.1:8000";
  return {
    plugins,
    build: {
      outDir: "dist",
      emptyOutDir: true,
      sourcemap: false,
      assetsInlineLimit: 0, // strict CSP: no data: URLs, font stays a file
      modulePreload: { polyfill: false },
      chunkSizeWarningLimit: 800,
    },
    server: {
      port: 5173,
      proxy: mode === "proxy" ? { "/api": { target: backend, changeOrigin: false, ws: false } } : undefined,
    },
  };
});
