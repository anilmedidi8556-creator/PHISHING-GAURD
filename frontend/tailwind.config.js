/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        primary: {
          DEFAULT: '#2563EB',
          hover: '#1D4ED8',
          light: '#3B82F6',
          subtle: '#EFF6FF',
        },
        heading: '#163B70',
        body: '#172B4D',
        dashboard: '#F4F8FF',
        border: '#DCE6F1',
        card: '#FFFFFF',
        // Enterprise Navy Mapping
        navy: {
          950: '#0F2648',
          900: '#163B70',
          800: '#172B4D',
          700: '#F4F8FF',
          600: '#DCE6F1',
          500: '#64748B',
          400: '#94A3B8',
          300: '#CBD5E1',
          200: '#E2E8F0',
          100: '#F1F5F9',
        },
        // Replaced neon cyan with professional Royal Blue
        cyan: {
          DEFAULT: '#2563EB',
          dark: '#1D4ED8',
          light: '#60A5FA',
          glow: 'rgba(37, 99, 235, 0.12)',
        },
      },
      boxShadow: {
        'subtle': '0 1px 3px rgba(22, 59, 112, 0.06), 0 1px 2px rgba(22, 59, 112, 0.04)',
        'cyan-glow': '0 2px 8px -1px rgba(37, 99, 235, 0.12)',
        'cyan-glow-lg': '0 4px 14px -1px rgba(37, 99, 235, 0.16)',
      },
      animation: {
        'pulse-slow': 'pulse 3s cubic-bezier(0.4, 0, 0.6, 1) infinite',
      }
    },
  },
  plugins: [],
}
