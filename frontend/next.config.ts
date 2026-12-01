import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // Enable standalone output for Docker; omit on Vercel (VERCEL=1) where
  // Vercel's Next.js 16 build adapter handles server packaging natively.
  output: process.env.VERCEL ? undefined : "standalone",

  // Allow API calls from the backend domain
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "X-XSS-Protection", value: "1; mode=block" },
          { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
        ],
      },
    ];
  },
};

export default nextConfig;
