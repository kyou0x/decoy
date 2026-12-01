import { defineConfig } from "@hey-api/openapi-ts";

// Input is the OpenAPI JSON exported by `just gen-client`.
export default defineConfig({
  input: process.env.DECOY_OPENAPI ?? "/tmp/decoy-openapi.json",
  output: "src/client",
  plugins: ["@hey-api/client-axios"],
});
