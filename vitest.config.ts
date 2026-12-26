import { defineConfig } from "vitest/config";

// Run only the TypeScript source tests. Without this, Vitest would also pick up
// the compiled copies under dist/, which cannot resolve their fixture paths.
export default defineConfig({
  test: {
    // A test that forgets a stub fails here, and does not call the AWS account of the developer.
    env: {
      AWS_ENDPOINT_URL: "http://127.0.0.1:9",
      AWS_ACCESS_KEY_ID: "test",
      AWS_SECRET_ACCESS_KEY: "test",
      AWS_SESSION_TOKEN: "",
      AWS_PROFILE: "",
      AWS_CONFIG_FILE: "/dev/null",
      AWS_SHARED_CREDENTIALS_FILE: "/dev/null",
      AWS_EC2_METADATA_DISABLED: "true",
    },
    include: ["tools/src/**/*.test.ts", "evaluation/**/*.test.ts"],
  },
});
