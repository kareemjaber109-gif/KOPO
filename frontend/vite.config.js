import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': {
        // 127.0.0.1, not "localhost": on Windows "localhost" can resolve to IPv6 (::1)
        // first, while uvicorn listens on IPv4 only, so the proxy would never reach it.
        target: process.env.KOPO_API_PROXY || 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
    },
  },
})