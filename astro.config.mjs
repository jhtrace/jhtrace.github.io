import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';

// Code blocks in posts. Fence options, all optional:
//   ```c title="src/foo.c" {3,7-9}
// title="..."  shows a file name or caption above the block.
// {3,7-9}      highlights those lines.
// ```diff      colors added and removed lines.
function parseLines(meta) {
  const m = meta.match(/\{([\d,\s-]+)\}/);
  const set = new Set();
  if (!m) return set;
  for (const part of m[1].split(',')) {
    const [a, b] = part.trim().split('-').map(Number);
    if (!a) continue;
    for (let i = a; i <= (b || a); i++) set.add(i);
  }
  return set;
}

const textOf = (n) => (n.type === 'text' ? n.value : (n.children ?? []).map(textOf).join(''));

const codeExtras = {
  name: 'code-extras',
  line(node, line) {
    const meta = this.options.meta?.__raw ?? '';
    if (parseLines(meta).has(line)) this.addClassToHast(node, 'hl');
    if (this.options.lang === 'diff') {
      const first = textOf(node);
      if (first.startsWith('+')) this.addClassToHast(node, 'add');
      else if (first.startsWith('-')) this.addClassToHast(node, 'del');
    }
  },
  pre(node) {
    node.properties['data-lang'] = this.options.lang;
  },
  root(root) {
    const meta = this.options.meta?.__raw ?? '';
    const title = meta.match(/title="([^"]+)"/)?.[1];
    if (!title) return;
    const pre = root.children.find((n) => n.type === 'element' && n.tagName === 'pre');
    if (!pre) return;
    root.children = [{
      type: 'element',
      tagName: 'figure',
      properties: { className: ['code'] },
      children: [
        { type: 'element', tagName: 'figcaption', properties: {}, children: [{ type: 'text', value: title }] },
        pre,
      ],
    }];
  },
};

// When a custom domain is added later, change `site` to it and add public/CNAME.
// Canonical URLs, the sitemap and robots.txt all follow this value.
export default defineConfig({
  site: 'https://jhtrace.github.io',
  integrations: [sitemap({ filter: (page) => !page.includes('/admin/') })],
  markdown: {
    shikiConfig: {
      themes: { light: 'github-light', dark: 'github-dark' },
      defaultColor: false,
      wrap: false,
      transformers: [codeExtras],
    },
  },
});
