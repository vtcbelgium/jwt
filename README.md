# JWTDebugger

Private in-browser JWT decoder, claims inspector, and signature tools—tokens never leave your device.

**Live:** [https://jwt.othrys.be](https://jwt.othrys.be)

## How it works

JWTDebugger runs **100% in your browser**. JWTs and secrets are processed locally with **zero uploads** to any server. **No account** is required. The app uses **no tracking cookies**.

## Run locally

```bash
npm ci
npm run dev
```

Open the URL shown by Vite (typically `http://localhost:5173`). To build static assets:

```bash
npm run build
npm run preview
```