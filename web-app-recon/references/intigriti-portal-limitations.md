# Intigriti Researcher Portal (SPA Shell Limitation)

Observed: 2026-09-22

- Program detail URL: `https://app.intigriti.com/researcher/programs/{vendor}/{program}/detail`
- Response: Stencil SSR shell, 200 OK, empty `<app-program-detail>` — no program scope data unless JS hydrates it with a valid researcher session.
- Cookies alone are insufficient: authenticated cookies still return the empty shell without browser JS execution context.
- Public API endpoints attempted: `/api/core/public/programs/{uuid}`, `/api/v1/programs`, `/api/programs` → 404.
- The public share endpoint `/api/core/public/programs/{uuid}/share` returns PNG image, not JSON scope data.
- If you need program scope from Intigriti: require either a valid researcher account + JS context, or pivot to public pages (main site, blog) for indirect recon.
- Do NOT spend time reverse-engineering obfuscated JS bundles for API URLs on authenticated SPAs — low yield.
