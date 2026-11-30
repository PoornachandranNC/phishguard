import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "monospace"],
      },
      colors: {
        brand: {
          50:  "#f0f4ff",
          100: "#e0e9ff",
          400: "#818cf8",
          500: "#6366f1",
          600: "#4f46e5",
          700: "#4338ca",
        },
        danger: {
          400: "#f87171",
          500: "#ef4444",
          600: "#dc2626",
          glow: "rgba(239,68,68,0.35)",
        },
        safe: {
          400: "#4ade80",
          500: "#22c55e",
          600: "#16a34a",
          glow: "rgba(34,197,94,0.35)",
        },
        surface: {
          900: "#0a0a0f",
          800: "#12121c",
          700: "#1a1a2e",
          600: "#22223a",
          500: "#2d2d4a",
        },
      },
      animation: {
        "fade-in":    "fadeIn 0.5s ease forwards",
        "slide-up":   "slideUp 0.5s ease forwards",
        "pulse-glow": "pulseGlow 2s ease-in-out infinite",
        "spin-slow":  "spin 3s linear infinite",
        shimmer:      "shimmer 1.5s infinite",
      },
      keyframes: {
        fadeIn:    { from: { opacity: "0" },                 to: { opacity: "1" } },
        slideUp:   { from: { opacity: "0", transform: "translateY(24px)" }, to: { opacity: "1", transform: "translateY(0)" } },
        pulseGlow: { "0%,100%": { opacity: "0.6" },          "50%": { opacity: "1" } },
        shimmer: {
          "0%":   { backgroundPosition: "-200% 0" },
          "100%": { backgroundPosition: "200% 0" },
        },
      },
      backdropBlur: { xs: "2px" },
      boxShadow: {
        glass:   "0 8px 32px rgba(0,0,0,0.4), inset 0 1px 0 rgba(255,255,255,0.06)",
        danger:  "0 0 40px rgba(239,68,68,0.3), 0 8px 32px rgba(0,0,0,0.4)",
        safe:    "0 0 40px rgba(34,197,94,0.3), 0 8px 32px rgba(0,0,0,0.4)",
        brand:   "0 0 40px rgba(99,102,241,0.25), 0 8px 32px rgba(0,0,0,0.4)",
      },
    },
  },
  plugins: [],
};

export default config;
