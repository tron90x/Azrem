import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  use: { baseURL: "http://127.0.0.1:1430", viewport: { width: 1280, height: 900 } },
  webServer: { command: "npm run dev", url: "http://127.0.0.1:1430", reuseExistingServer: false },
});
