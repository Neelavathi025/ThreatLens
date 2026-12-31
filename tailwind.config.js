/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,jsx}",
  ],
  theme: {
    extend: {
      colors: {
        soc: {
          canvas: "#090e18",
          surface: "#0e1624",
          elevated: "#131d2e",
          border: "#1c2a3f",
          borderStrong: "#293b56",
          accent: "#14b8a6",
          cyan: "#22d3ee",
        },
      },
      fontFamily: {
        display: ['"Plus Jakarta Sans"', "system-ui", "sans-serif"],
        sans: ['"IBM Plex Sans"', "system-ui", "sans-serif"],
        mono: ['"JetBrains Mono"', "ui-monospace", "monospace"],
      },
    },
  },
  plugins: [],
};
