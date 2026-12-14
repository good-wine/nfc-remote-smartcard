/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./src/**/*.{ts,tsx,css,html}",
  ],
  theme: {
    extend: {
      colors: {
        nfc: {
          bg: "rgb(var(--nfc-bg) / <alpha-value>)",
          card: "rgb(var(--nfc-card) / <alpha-value>)",
          line: "rgb(var(--nfc-line) / <alpha-value>)",
          fg: "rgb(var(--nfc-fg) / <alpha-value>)",
          "fg-muted": "rgb(var(--nfc-fg-muted) / <alpha-value>)",
          accent: "rgb(var(--nfc-accent) / <alpha-value>)",
          ok: "rgb(var(--nfc-ok) / <alpha-value>)",
          warn: "rgb(var(--nfc-warn) / <alpha-value>)",
          err: "rgb(var(--nfc-err) / <alpha-value>)",
        },
      },
    },
  },
  plugins: [],
}
