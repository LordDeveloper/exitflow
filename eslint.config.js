import js from '@eslint/js';
import reactHooks from 'eslint-plugin-react-hooks';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['web-dist/**', 'node_modules/**'] },
  { ...js.configs.recommended, files: ['**/*.{js,mjs,cjs}'] },
  ...tseslint.configs.recommended,
  {
    files: ['frontend/src/**/*.js'],
    languageOptions: {
      globals: {
        window: 'readonly', document: 'readonly', localStorage: 'readonly',
        fetch: 'readonly', AbortSignal: 'readonly', AbortController: 'readonly',
        URL: 'readonly', Event: 'readonly', CustomEvent: 'readonly', TextEncoder: 'readonly',
        btoa: 'readonly', atob: 'readonly', setTimeout: 'readonly', clearTimeout: 'readonly',
        setInterval: 'readonly', clearInterval: 'readonly', requestAnimationFrame: 'readonly',
        cancelAnimationFrame: 'readonly', navigator: 'readonly', queueMicrotask: 'readonly',
        console: 'readonly', crypto: 'readonly', sessionStorage: 'readonly',
      },
    },
  },
  {
    files: ['frontend/src/**/*.{ts,tsx}'],
    plugins: { 'react-hooks': reactHooks },
    rules: reactHooks.configs.recommended.rules,
  },
);
