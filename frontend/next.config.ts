// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import type { NextConfig } from "next";

const apiInternal =
  process.env.DECOY_API_INTERNAL_URL ?? "http://localhost:8000";

const nextConfig: NextConfig = {
  output: "standalone",
  async rewrites() {
    // In `next dev` there is no Caddy; proxy /api to FastAPI.
    if (process.env.NODE_ENV !== "development") return [];
    return [
      { source: "/api/:path*", destination: `${apiInternal}/api/:path*` },
    ];
  },
};

export default nextConfig;
