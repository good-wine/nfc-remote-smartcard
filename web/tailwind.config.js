/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{ts,tsx,css,html}",
  ],
  theme: {
    extend: {
      colors: {
        nfc: {
          bg: "rgb(var(--nfc-bg) / <alpha-value>)",
          "bg-elevated": "rgb(var(--nfc-bg-elevated) / <alpha-value>)",
          card: "rgb(var(--nfc-card) / <alpha-value>)",
          line: "rgb(var(--nfc-line) / <alpha-value>)",
          "line-hover": "rgb(var(--nfc-line-hover) / <alpha-value>)",
          fg: "rgb(var(--nfc-fg) / <alpha-value>)",
          "fg-muted": "rgb(var(--nfc-fg-muted) / <alpha-value>)",
          "fg-subtle": "rgb(var(--nfc-fg-subtle) / <alpha-value>)",
          accent: "rgb(var(--nfc-accent) / <alpha-value>)",
          "accent-hover": "rgb(var(--nfc-accent-hover) / <alpha-value>)",
          "accent-active": "rgb(var(--nfc-accent-active) / <alpha-value>)",
          "accent-text": "rgb(var(--nfc-accent-text) / <alpha-value>)",
          ok: "rgb(var(--nfc-ok) / <alpha-value>)",
          warn: "rgb(var(--nfc-warn) / <alpha-value>)",
          err: "rgb(var(--nfc-err) / <alpha-value>)",
        },
      },
      fontFamily: {
        sans: ["var(--nfc-font-sans)"],
        mono: ["var(--nfc-font-mono)"],
      },
      borderRadius: {
        sm: "var(--nfc-radius-sm)",
        DEFAULT: "var(--nfc-radius)",
        lg: "var(--nfc-radius-lg)",
        full: "var(--nfc-radius-full)",
      },
      spacing: {
        1: "var(--nfc-space-1)",
        2: "var(--nfc-space-2)",
        3: "var(--nfc-space-3)",
        4: "var(--nfc-space-4)",
        5: "var(--nfc-space-5)",
        6: "var(--nfc-space-6)",
        8: "var(--nfc-space-8)",
        10: "var(--nfc-space-10)",
      },
      animation: {
        "spin-scan": "scanMove 2.2s ease-in-out infinite",
        "fade-in": "nfc-fadeIn var(--nfc-transition-normal) ease-out",
        "pulse-scan": "pulseScan 2s ease-in-out infinite",
      },
    },
  },
  plugins: [],
}
