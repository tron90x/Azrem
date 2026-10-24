import { defineConfig } from "vite";

export default defineConfig({
  server: {
    port: 1430,
    strictPort: true,
    watch: { ignored: ["**/target/**", "**/src-tauri/**", "**/test-results/**", "**/playwright-report/**"] },
  },
  clearScreen: false,
});
