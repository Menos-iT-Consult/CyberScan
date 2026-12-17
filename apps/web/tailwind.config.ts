import type { Config } from "tailwindcss";

export default {
  content: ["./app/**/*.{js,ts,jsx,tsx,mdx}", "./components/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        ink: "rgb(var(--canvas-rgb) / <alpha-value>)",
        panel: "rgb(var(--surface-rgb) / <alpha-value>)",
        muted: "rgb(var(--surface-muted-rgb) / <alpha-value>)",
        line: "rgb(var(--border-rgb) / <alpha-value>)",
        accent: "rgb(var(--accent-rgb) / <alpha-value>)",
        amber: {
          DEFAULT: "rgb(var(--accent-rgb) / <alpha-value>)",
          400: "rgb(var(--warning-rgb) / <alpha-value>)",
          500: "rgb(var(--accent-rgb) / <alpha-value>)",
          hover: "rgb(var(--accent-hover-rgb) / <alpha-value>)",
          contrast: "rgb(var(--accent-contrast-rgb) / <alpha-value>)",
        },
        emerald: "rgb(var(--pass-rgb) / <alpha-value>)",
        rose: {
          400: "rgb(var(--critical-rgb) / <alpha-value>)",
          500: "rgb(var(--critical-rgb) / <alpha-value>)",
        },
        gray: {
          100: "rgb(var(--text-primary-rgb) / <alpha-value>)",
          200: "rgb(var(--text-primary-rgb) / <alpha-value>)",
          400: "rgb(var(--text-secondary-rgb) / <alpha-value>)",
          500: "rgb(var(--text-muted-rgb) / <alpha-value>)",
          600: "rgb(var(--text-faint-rgb) / <alpha-value>)",
        },
      },
      fontFamily: {
        sans: ["var(--font-geist)", "Inter", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "monospace"],
      },
    },
  },
  plugins: [],
} satisfies Config;
