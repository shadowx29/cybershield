/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        page: '#F7F8FA',
        ink: '#111827',
        muted: '#6B7280',
        line: '#E5E7EB',
        primary: { DEFAULT: '#2563EB', hover: '#1D4ED8', tint: '#EFF6FF' },
        risk: {
          high: '#DC2626', highbg: '#FEF2F2',
          med: '#D97706', medbg: '#FFFBEB',
          low: '#16A34A', lowbg: '#F0FDF4',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'monospace'],
      },
      boxShadow: { card: '0 1px 3px rgba(0,0,0,0.06)' },
    },
  },
  plugins: [],
};
