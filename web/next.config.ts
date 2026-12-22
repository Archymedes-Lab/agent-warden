import path from "node:path";
import type { NextConfig } from "next";

// Static export: the whole lab site is pre-rendered and served by a Cloudflare static-assets Worker.
const config: NextConfig = {
  output: "export",
  trailingSlash: true,
  reactStrictMode: true,
  poweredByHeader: false,
  images: { unoptimized: true },
  turbopack: { root: path.resolve(".") },
};
export default config;
