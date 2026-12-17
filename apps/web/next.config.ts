import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  transpilePackages: ["@cyberscan/api", "@cyberscan/shared"],
};

export default nextConfig;
