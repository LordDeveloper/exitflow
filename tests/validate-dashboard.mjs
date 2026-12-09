import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';

const directory = new URL('../web-dist/', import.meta.url);
assert.deepEqual(readdirSync(directory), ['index.html'], 'Vite must produce one self-contained dashboard');
const html = readFileSync(new URL('index.html', directory), 'utf8');
assert.match(html, /<div\s+id="root"/);
assert.match(html, /<script\b[^>]*>[\s\S]+?<\/script>/);
assert.match(html, /<style\b[^>]*>[\s\S]+?<\/style>/);
assert.doesNotMatch(html, /<script\b[^>]*\bsrc\s*=/i, 'Scripts must be embedded');
assert.doesNotMatch(html, /<link\b[^>]*\brel=["'](?:stylesheet|modulepreload)["']/i, 'Styles and modules must be embedded');
assert.doesNotMatch(html, /(?:frontend\/src\/|\/node_modules\/|\/assets\/[^"'\s]+\.(?:js|css))/);
