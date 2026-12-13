# SkinTrade Steam Auth (Layero)

This directory is a standalone Node.js service. It does not modify or serve the main SkinTrade website.

## Layero project settings

- Root directory: `steam-auth-service`
- Build command: leave empty
- Start command: `npm start`
- Runtime: Node.js 20 or newer

## Environment variables

- `PUBLIC_URL`: the deployed Layero service URL, for example `https://your-service.layero.app`
- `SITE_ORIGIN`: `https://skintrade.netlify.app`
- `SESSION_SECRET`: a random secret of at least 32 characters

## Endpoints

- `GET /health`
- `GET /auth/login` — starts Steam OpenID login
- `GET /auth/callback` — Steam OpenID callback
- `POST /auth/exchange` — exchanges the one-time callback code for a short-lived API session token
- `GET /auth/me` — profile, requires `Authorization: Bearer <token>`
- `GET /auth/inventory` — CS2 inventory, requires bearer token

The frontend must initiate login by navigating the browser to `/auth/login`, then read the one-time code from the URL fragment after returning to the site and exchange it at `/auth/exchange`. The current Netlify frontend has not yet been switched to this API.
