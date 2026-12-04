# jhtrace.github.io

Personal site of jhtrace: kernel and Windows notes, security advisories and writing.
Built with [Astro](https://astro.build) and deployed to GitHub Pages.

## Edit content

- **Web editor:** open `https://jhtrace.github.io/admin/` and sign in with GitHub.
  Posts, profile and the security record are all editable there. Saving commits to `main`, which redeploys the site.
- **By hand:** posts live in `src/content/posts/*.md`; profile and security record in `src/data/profile.json` and `src/data/cv.json`.

## Writing posts

- Start a vulnerability write-up from `templates/vulnerability-writeup.md`: copy it to
  `src/content/posts/<name>.md`. Keep `draft: true` until it is ready.
- Code blocks: ` ```c title="src/file.c" {3,7-9} ` shows a file name and highlights lines 3 and 7–9.
  ` ```diff ` colors added and removed lines.

## Local development

```sh
npm install
npm run dev      # http://localhost:4321
npm run build    # outputs to dist/
```

## One-time setup

1. **Pages:** Settings → Pages → Build and deployment → Source: **GitHub Actions**.
2. **Two-factor login:** turn on two-factor authentication on the GitHub account
   (Settings → Password and authentication). Every sign-in to `/admin` goes through GitHub,
   so it always requires the phone (GitHub Mobile approval or authenticator code).
3. **OAuth relay for `/admin`:**
   - Deploy [Sveltia CMS Authenticator](https://github.com/sveltia/sveltia-cms-auth) to Cloudflare Workers (free).
   - Create a GitHub OAuth App (Settings → Developer settings → OAuth Apps) with the callback URL
     `https://<worker>.workers.dev/callback`.
   - Set the worker's `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, and `ALLOWED_DOMAINS=jhtrace.github.io`.
   - Put the worker URL in `public/admin/config.yml` → `backend.base_url`.

## Custom domain (later)

Change `site` in `astro.config.mjs`, add `public/CNAME` with the domain, and set the domain in Settings → Pages.
