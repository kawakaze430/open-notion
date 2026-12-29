import { spawn } from "node:child_process";
import { once } from "node:events";
import { fileURLToPath } from "node:url";
import { startGateway } from "./local-gateway.mjs";

const key = process.env.POSTHOG_CODE_E2E_GATEWAY_PERSONAL_API_KEY;
const gateway = key?.trim() ? null : await startGateway();
try {
  const env = { ...process.env };
  if (gateway) {
    process.stdout.write("Desktop E2E: local model gateway, real adapters\n");
    env.POSTHOG_CODE_E2E_GATEWAY_URL = gateway.url;
    env.POSTHOG_CODE_E2E_GATEWAY_PERSONAL_API_KEY = gateway.token;
    env.NO_PROXY = [env.NO_PROXY, "127.0.0.1"].filter(Boolean).join(",");
    env.no_proxy = env.NO_PROXY;
  }
  const child = spawn(
    process.execPath,
    [
      fileURLToPath(
        new URL("./vitest.mjs", import.meta.resolve("vitest/package.json")),
      ),
      "run",
      "--config",
      "vitest.e2e.config.ts",
      ...process.argv.slice(2),
    ],
    { stdio: "inherit", env },
  );
  const [code] = await once(child, "exit");
  process.exitCode = code ?? 1;
} finally {
  gateway?.close();
}
