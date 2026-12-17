# Vercel deploy (aimz-zeta)

Flask + Mongo cannot run as plain static — use Python serverless entry.

## 1. Files needed in repo root
- `app.py`
- `api/index.py`  ← Vercel entry
- `vercel.json`
- `requirements.txt`
- `static/index.html`
- `license.py`

## 2. Vercel Dashboard → Project → Settings → Environment Variables
Add **all** of these (Production):
```
MONGO_URI=mongodb+srv://...
DB_NAME=VerifyBot
ADMIN_KEY=1122
DLL_LICENSE_ENABLED=false
```

## 3. Deploy
- Framework Preset: **Other**
- Install: `pip install -r requirements.txt`
- Redeploy

## 4. Test
```
https://aimz-zeta.vercel.app/
https://aimz-zeta.vercel.app/api/status
https://aimz-zeta.vercel.app/api/apk/login  (POST)
```

Blank white page = build failed or env missing (Mongo connection crash on import).
Check Vercel → Deployments → Building / Functions logs.
