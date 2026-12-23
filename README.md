# دُنگِ ما (Dong App) 💸

A production-ready, mobile-first Persian (RTL) group expense & **"Dong" (دُنگ)** splitting web app running on **Cloudflare Workers** + **Cloudflare KV**, with optional **Gemini 2.5 Flash** vision verification for Iranian bank transfer receipts (**رسید کارت‌به‌کارت**).

---

## Features

- **Real-Time Synced Friends & Profiles (`DONG_KV`):**
  - Pre-seeds **اهورا**, **میثاق**, **احمد**, and **علی** on first run.
  - Add/edit/remove members, configure optional **16-digit Iranian bank card numbers** (with automatic bank name detection), and upload custom profile photos (auto-cropped & compressed client-side via `<canvas>` to `150×150` WebP/JPEG).
  - Tap any member card to open their animated bottom-sheet profile with net balance (**طلبکار / بدهکار / تسویه**), full transaction history, and quick actions.
- **Add Expense ("ثبت دنگ"):**
  - Payer selector, live 3-digit comma Toman formatting, quick amount chips, smart reason chips (پیتزا، فست‌فود، کافه، اسنپ، سوپرمارکت، نوشیدنی، بلیت، شارژ و نت، متفرقه), custom reason input, and toggleable split participants with live per-person share calculation.
- **Smart Settlement & Card-to-Card ("کارت‌به‌کارت"):**
  - Greedy minimum-transaction settlement engine (**کی به کی چقدر بده**).
  - Animated settlement modal with 1-tap copy for recipient card number, exact debt amount, and auto-generated tracking code (`#DG-XXXX`).
  - 1-tap **"کپی گزارش گروهی"** button formatted with emojis for Telegram & WhatsApp.
- **AI Receipt Proof & Auto-Zero Debt ("اثبات پرداخت هوشمند"):**
  - Upload a bank transfer receipt screenshot inside the settlement modal.
  - When `GEMINI_API_KEY` is configured, `/api/verify-receipt` calls **Gemini 2.5 Flash** (`gemini-2.5-flash`) to verify transfer success, amount match (handling both Toman and Rial), destination card match, and duplicate receipt prevention via reference number (`شماره پیگیری`) and SHA-256 image hashing in KV.
  - When `GEMINI_API_KEY` is not set, provides a clean **"تأیید دستی گیرنده"** fallback flow so the app works immediately out of the box.
  - Automatically zeroes out the debt, archives the receipt proof in history, and triggers a celebration confetti + animated green checkmark overlay.

---

## Quick Start & Deployment

### 1. Prerequisites
- Node.js 18+ and [Wrangler CLI](https://developers.cloudflare.com/workers/wrangler/) (`npx wrangler`).
- A Cloudflare account.

### 2. Create the KV Namespace
```bash
npx wrangler kv namespace create DONG_KV
```
Copy the returned `id` and paste it into `wrangler.toml`:
```toml
[[kv_namespaces]]
binding = "DONG_KV"
id = "YOUR_ACTUAL_KV_NAMESPACE_ID"
```

### 3. (Optional) Enable AI Receipt Verification
Set your Gemini API key as a Cloudflare Worker secret (never commit it to `wrangler.toml`):
```bash
npx wrangler secret put GEMINI_API_KEY
```

### 4. Local Development
```bash
npx wrangler dev
```
Open the local URL printed by Wrangler. For local AI testing, create a `.dev.vars` file (do not commit it):
```env
GEMINI_API_KEY=your_gemini_api_key_here
```

### 5. Deploy to Cloudflare Workers
```bash
npx wrangler deploy
```

---

## Project Structure

- `worker.js` — Single-file Cloudflare Worker serving the Persian RTL frontend at `/` and REST APIs at `/api/*`.
- `wrangler.toml` — Cloudflare Worker config with `DONG_KV` binding, `nodejs_compat`, and Workers Logs & Traces observability.
- `README.md` — Setup, deployment, and API reference.

---

## REST API Reference

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/state` | Fetch full synced state, balances, minimum-transaction debts, and `aiEnabled` flag (auto-seeds defaults on first run). |
| `POST` | `/api/members` | Add a new member (`name`, optional `cardNumber`, optional compressed `avatar`). |
| `PUT` | `/api/members/:id` | Update member name, card number, or avatar. |
| `DELETE` | `/api/members/:id` | Delete a settled member (keeps at least 2 members). |
| `POST` | `/api/expenses` | Record a new expense (`payerId`, `amount`, `splitAmong`, `reason`). |
| `DELETE` | `/api/expenses/:id` | Remove an expense. |
| `POST` | `/api/verify-receipt` | Verify a bank transfer receipt via Gemini 2.5 Flash vision, block duplicates, and auto-zero debt. |
| `POST` | `/api/settle` | Record a manual settlement (`fromId`, `toId`, `amount`, `trackingCode`, optional `receiptThumb`). |
| `DELETE` | `/api/settlements/:id` | Undo a recorded settlement. |