/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        // CyberShield dark theme — built on #04131D (deep) and #536477 (slate)
        page: '#04131D',
        surface: '#0A1E2C',
        ink: '#E6EEF5',
        muted: '#8A9CB0',
        line: '#1D3A50',
        primary: { DEFAULT: '#536477', hover: '#6A7E93', tint: '#12293B' },
        risk: {
          high: '#F87171', highbg: '#3A1A22',
          med: '#FBBF24', medbg: '#3A2C12',
          low: '#34D399', lowbg: '#0E3227',
        },
        gray: {
          50: '#0A1E2C', 100: '#102838', 200: '#16344A', 300: '#24455E',
          400: '#536477', 500: '#7D90A4', 600: '#9DB0C2', 700: '#C2D0DD',
          800: '#DCE6EF', 900: '#EEF4F9',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'monospace'],
      },
      boxShadow: { card: '0 1px 3px rgba(0,0,0,0.35)' },
    },
  },
  plugins: [],
};
