import react from '@vitejs/plugin-react';
import { defineConfig, type IndexHtmlTransformContext, type PluginOption } from 'vite';
import { viteSingleFile } from 'vite-plugin-singlefile';

const backendTarget = process.env.EXITFLOW_BACKEND_URL ?? 'http://127.0.0.1:8080';
const backendOrigin = new URL(backendTarget).origin;

const routerosProxy = {
  name: 'exitflow-routeros-proxy',
  transformIndexHtml(html: string, context: IndexHtmlTransformContext) {
    if (!context.server) return html;
    const script = `<script>(function(){const original=window.fetch;window.fetch=function(resource,init){if(typeof resource==='string'){const match=resource.match(/^(https?):\\/\\/([^/?#]+)(\\/rest(?:\\/|\\?|#|$).*)$/i);if(match)resource=window.location.origin+'/proxy/'+match[1].toLowerCase()+'/'+match[2]+match[3]}return original.call(this,resource,init)}})();</script>`;
    return html.replace('<head>', `<head>${script}`);
  },
} as PluginOption;

export default defineConfig({
  plugins: [react(), routerosProxy, viteSingleFile()],
  server: {
    host: '127.0.0.1',
    proxy: {
      '/dashboard': {
        target: backendTarget,
        changeOrigin: true,
        configure(proxy) {
          proxy.on('proxyReq', (request) => request.setHeader('Origin', backendOrigin));
        },
      },
      '/proxy': { target: backendTarget, changeOrigin: true },
      '/flags': { target: backendTarget, changeOrigin: true },
      '/fonts': { target: backendTarget, changeOrigin: true },
    },
  },
  build: {
    outDir: 'web-dist',
    emptyOutDir: true,
    target: 'es2022',
  },
});
