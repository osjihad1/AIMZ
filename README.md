# AIMZ — APK Auth

Single-surface login API for X-AIM APK.

**Repo:** https://github.com/osjihad1/AIMZ  
**Live:** https://aimz-zeta.vercel.app

## Structure (repo root)

```
AIMZ/
  app.py              # Flask app
  api/index.py        # Vercel entry (required — do not leave empty)
  vercel.json
  requirements.txt
  Procfile
  .env.example
  .gitignore
  README.md
```

## Vercel env (required)

| Name | Example |
|------|---------|
| `MONGO_URI` | `mongodb+srv://user:pass@cluster.mongodb.net/VerifyBot?retryWrites=true&w=majority` |
| `DB_NAME` | `VerifyBot` |
| `ADMIN_KEY` | your secret |
| `ENV` | `production` |

Redeploy after setting env.

## Check

```bash
curl -sS https://aimz-zeta.vercel.app/
curl -sS https://aimz-zeta.vercel.app/api/status
# mongo must be true
```

## Add user / login

```bash
curl -sS -X POST https://aimz-zeta.vercel.app/api/apk/users/add \
  -H 'Content-Type: application/json' \
  -H "X-API-Key: YOUR_ADMIN_KEY" \
  -d '{"username":"NADIM","password":"1234","days":30,"hwid_lock":false}'

curl -sS -X POST https://aimz-zeta.vercel.app/api/apk/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"NADIM","password":"1234"}'
```

## Push to GitHub

```bash
# replace local AIMZ folder contents with this zip, then:
cd AIMZ
git add -A
git commit -m "apk auth fix: mongo reconnect + root status"
git push origin main
```

Do **not** commit `.env`. Use Vercel dashboard for secrets.
