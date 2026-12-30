import { defineConfig, devices } from "@playwright/test";

const baseURL = "http://127.0.0.1:3100";

export default defineConfig({
  testDir: "./tests/e2e",
  use: {
    baseURL,
    channel: process.env.NETSCOPE_BROWSER_CHANNEL,
  },
  projects: [
    { name: "desktop", use: devices["Desktop Chrome"] },
    { name: "mobile", use: devices["Pixel 7"] },
  ],
  webServer: [
    {
      command: "npm run start -- --hostname 127.0.0.1 --port 3100",
      url: baseURL,
      reuseExistingServer: false,
    },
    {
      command:
        "node tests/fixtures/prepare-catalog.mjs && node node_modules/next/dist/bin/next build playwright/.cache/catalog && node node_modules/next/dist/bin/next start playwright/.cache/catalog --hostname 127.0.0.1 --port 3101",
      url: "http://127.0.0.1:3101",
      timeout: 120000,
      reuseExistingServer: false,
    },
  ],
});
