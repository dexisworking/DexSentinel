import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        bg: "var(--sec-bg)",
        ink: "var(--sec-ink)",
        accent: "var(--accent)",
        "accent-glow": "var(--accent-glow)",
        "accent-pale": "var(--accent-pale)",
        danger: "var(--danger)",
        warn: "var(--warn)",
        safe: "var(--safe)",
        "sec-surface": "var(--sec-surface)",
        "sec-rule": "var(--sec-rule)",
        "sec-muted": "var(--sec-muted)",
      },
      fontFamily: {
        inter: ["var(--font-inter)", "sans-serif"],
        mono: ["var(--font-mono)", "monospace"],
      },
      borderRadius: {
        sm: "8px",
        DEFAULT: "14px",
        lg: "20px",
        pill: "999px",
      },
    },
  },
  plugins: [],
};

export default config;
