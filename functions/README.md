# Firebase Functions (not deployed)

> **These functions are not running.** The live backend is the Cloudflare Worker in
> [`worker/`](../worker/). `index.html` points the AI assistant at it, and
> `https://darknode.ai/api/chat` answers 404 because no function is deployed. Nothing
> here needs to be set up to run Darknode. The code is kept as a fallback, and
> `firebase deploy` prints a harmless warning about the missing `chat` function.

`index.js` has two functions:

- `chat`: an AI proxy for the free models. It holds the provider keys, calls the provider
  and streams the answer back.
- `pair`: exchanges a one-time pairing code, created in the web settings, for the user's
  Darknode API key.

The Worker has moved on since this code was written: plan checks, daily message limits and
the paid models exist only there. Bring `chat` up to date before relying on it.

## How `chat` works

The web app is a static site, so any API key it ships is public. The keys live in the
function instead. If it is deployed, the browser can call
`/api/chat` (a same-origin Firebase Hosting rewrite → this function), and the
function injects the server key, calls the upstream provider, and streams the
answer back. Keys never reach the browser.

Providers served: **gemini** (default), **groq**, **openrouter**, **mistral**.
Every provider is normalized to OpenAI-style SSE so the client has one parser.
If a user enters their own key in *Settings → API Keys*, the app calls that
provider directly (BYOK) and skips the proxy.

## Setup, if you decide to deploy it

1. **Provide the keys to the function.** For local/dev, put them in
   `functions/.env` (gitignored):

   ```
   GEMINI_KEY=...
   GROQ_KEY=...
   OPENROUTER_KEY=...
   MISTRAL_KEY=...
   ```

   For production, prefer Secret Manager over `.env`:

   ```
   firebase functions:secrets:set GEMINI_KEY
   ```

   (and bind the secret to the function via `runWith`/`secrets` if you switch
   from `process.env` to `defineSecret`).

2. **Deploy.** Cloud Functions require the **Blaze** plan.

   ```
   firebase deploy --only functions,hosting
   ```

   `--only hosting` alone will not update the function.

## Notes

- Region: `us-central1` (matches the hosting rewrite in `firebase.json`).
