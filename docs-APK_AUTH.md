# APK Auth options

Per user:
- **username + password**
- **মেয়াদ (days)** → sets `expire`
- **HWID lock ON/OFF**
  - OFF: any device
  - ON: first login binds `hwid`; later mismatch → `HWID_MISMATCH`
- **Reset HWID** from panel

## Login
```json
POST /api/apk/login
{"username":"NADIM","password":"1234","hwid":"optional-device-id"}
```

## Admin add
```json
POST /api/apk/users/add
{
  "session_token":"...",
  "username":"NADIM",
  "password":"1234",
  "days": 30,
  "hwid_lock": true
}
```
