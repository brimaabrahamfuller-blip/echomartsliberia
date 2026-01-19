EchoMarts Liberia - Frontend (refactor)

What I changed
- Consolidated all styles into `style.css` (modern responsive layout, variables, components).
- Added `assets/js/main.js` with unified client behaviors: AI assistant stub, 360 viewer placeholder, 3D slideshow control, and cart helpers using localStorage.
- Updated `index.html` and `Mensfashion.html` to use the new CSS/JS and removed large inline styles.
- Added `SECURITY.md` with practical security recommendations.

Next steps for you
- Replace placeholder images in `imgAssets/` with high-quality, licensed photos. Keep filenames consistent.
- Integrate a backend for auth, payments, and order processing. See `SECURITY.md` for guidance.
- If you want, I can continue updating the rest of the pages (about, cart, payment, login, signup) to the new layout and wiring.

How to run locally
- Open `index.html` in a browser (no server required for the static site). For full features (payments, auth), a backend is required.

Notes
- The AI features are stubs/demo-only. Real AI search requires a backend or third-party API.
- 360 viewer expects a comma-separated list of image URLs in `data-360` attributes on product elements.


If you'd like, I can now: (1) update all remaining pages to the new unified layout and link the assets; (2) scaffold a minimal Node API for auth and payments; (3) add product detail pages with 360-view examples. Tell me which to prioritize.
