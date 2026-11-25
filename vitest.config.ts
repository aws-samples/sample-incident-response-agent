import { defineConfig } from "vitest/config";

// Run only the TypeScript source tests. Without this, Vitest would also pick up
// the compiled copies under dist/, which cannot resolve their fixture paths.
export default defineConfig({
  test: {
    include: ["tools/src/**/*.test.ts", "evaluation/**/*.test.ts"],
  },
});
