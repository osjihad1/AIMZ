# optimizer-auth

License + **APK auth** server for `https://optimizer.mscc.workers.dev`

## Layout
```
optimizer-auth/
  app.py              # Flask API (EXE + launcher + APK)
  license.py          # optional stub (DLL routes)
  static/
    index.html        # admin panel (+ APK Users)
  requirements.txt
  Procfile            # gunicorn
  runtime.txt
  .env.example
  docs-APK_AUTH.md
```

## GitHub
```bash
cd optimizer-auth
git init
git add .
git commit -m "optimizer auth + apk login"
gh repo create optimizer-auth --public --source=. --remote=origin --push
```
Or: GitHub → New repository → Upload this folder.

## Run local
```bash
cp .env.example .env
# edit MONGO_URI, ADMIN_KEY
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

## Cloudflare Worker / own host
Point process to `app:app`. Ensure `static/index.html` is served (Flask `static_folder='static'` already set in app).

## APK login
```
POST /api/apk/login
{"username":"NADIM","password":"1234"}
```

Panel (admin login) → **APK Users** → add user / days / HWID on-off.
