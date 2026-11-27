import path from "node:path";
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

/**
 * Rewrites built entry asset links from relative `./assets/...` to `__BASE_PATH__/assets/...`
 * so Rust's `serve_index` injects arbitrary panel prefixes (e.g. `/np-secret42` or `""`)
 * reliably regardless of whether the user opens `/prefix` with or without a trailing slash.
 */
function nodepulseBasePlaceholderPlugin(): Plugin {
  return {
    name: "nodepulse-base-placeholder",
    apply: "build",
    enforce: "post",
    transformIndexHtml(html) {
      return html
        .replace(/(href|src)=["'](?:\.\/)?assets\//g, '$1="__BASE_PATH__/assets/')
        .replace(
          "</head>",
          '  <script>\n      const RAW_BASE = "__BASE_PATH__";\n      window.__NP_BASE__ = RAW_BASE === "__BASE_" + "PATH__" ? "" : RAW_BASE;\n    </script>\n  </head>'
        );
    },
  };
}

export default defineConfig({
  base: "./",
  plugins: [react(), tailwindcss(), nodepulseBasePlaceholderPlugin()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  build: {
    outDir: path.resolve(__dirname, "../web/dist"),
    emptyOutDir: true,
    cssCodeSplit: false,
    sourcemap: false,
    rollupOptions: {
      output: {
        manualChunks: {
          "vendor-react": ["react", "react-dom", "@tanstack/react-query"],
          "vendor-charts": ["recharts"],
          "vendor-ui": [
            "@radix-ui/react-dialog",
            "@radix-ui/react-dropdown-menu",
            "@radix-ui/react-tooltip",
            "@tanstack/react-table",
            "lucide-react",
            "sonner",
          ],
        },
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:18080",
        changeOrigin: true,
      },
    },
  },
});
