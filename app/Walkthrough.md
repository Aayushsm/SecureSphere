# SecureSphere — Step-by-Step Module Testing & SQLite Verification Guide

This guide explains how to test each module and verify changes directly in SQLite.

---

## 1) Prerequisites

- Python virtual environment activated
- Dependencies installed
- `.env` configured (especially `SECRET_KEY`, `FERNET_KEY`)
- Database initialized/migrated
- App starts without import/model errors

Run app:

```bash
python run.py
```

Default URL:
`http://127.0.0.1:5000`

---

## 2) Useful SQLite Access

Open DB:

```bash
sqlite3 instance/securesphere.db
```

List all tables:

```sql
.tables
```

Show schema of a table:

```sql
.schema users
.schema activity_logs
```

Run any query, then exit:

```sql
.quit
```

---

## 3) Module-by-Module Testing

---

## Module A — Authentication & Account Lock

### UI Test Steps
1. Go to `/register`
2. Create a user (User A)
3. Logout and login with correct credentials
4. Try wrong password multiple times to trigger failed login tracking/lockout
5. If 2FA enabled, verify OTP flow via `/verify-otp`

### Expected
- Successful login with correct password
- Failed logins create warnings
- Lockout occurs after threshold
- OTP flow works for users with 2FA enabled

### SQLite Checks

```sql
SELECT id, username, email, failed_login_attempts, lockout_until, twofa_enabled, last_login_at
FROM users
ORDER BY id DESC
LIMIT 10;
```

```sql
SELECT id, user_id, event_type, event_status, details, created_at
FROM activity_logs
WHERE event_type LIKE 'login%' OR event_type LIKE 'otp%' OR event_type LIKE 'account_locked%'
ORDER BY id DESC
LIMIT 20;
```

---

## Module B — Privacy Settings + Feed Visibility

### UI Test Steps
1. Login as User A
2. Go to `/privacy/settings`
3. Change profile visibility + default post visibility
4. Create posts from `/posts/create` with `public`, `friends`, `private`
5. Login as User B and open `/feed`
6. Verify visibility logic

### Expected
- Own posts always visible to owner
- Public posts visible to everyone
- Friends/private logic follows your app rule implementation

### SQLite Checks

```sql
SELECT id, user_id, content, visibility, created_at
FROM posts
ORDER BY id DESC
LIMIT 20;
```

```sql
SELECT id, user_id, event_type, details, created_at
FROM activity_logs
WHERE event_type='privacy_settings_updated' OR event_type='post_created'
ORDER BY id DESC
LIMIT 20;
```

---

## Module C — Encrypted Messaging

### UI Test Steps
1. Login as User A
2. Go to `/messages`
3. Open chat with User B
4. Send message: "hello from A"
5. Login as User B and reply
6. Confirm messages render normally in chat UI

### Expected
- Messages readable in chat UI
- Stored values in DB should be encrypted token-like strings (not plaintext)

### SQLite Checks

```sql
SELECT id, sender_id, receiver_id, encrypted_content, created_at
FROM messages
ORDER BY id DESC
LIMIT 20;
```

> `encrypted_content` should not be plain message text.

```sql
SELECT id, user_id, event_type, details, created_at
FROM activity_logs
WHERE event_type='message_sent'
ORDER BY id DESC
LIMIT 20;
```

---

## Module D — Secure File Upload

### UI Test Steps
1. Login
2. Go to `/upload`
3. Upload allowed file (`.txt`, `.png`, etc. as configured)
4. Upload blocked file (`.exe` etc.)
5. Go to `/my-uploads`

### Expected
- Allowed file uploads successfully
- Blocked extension is rejected
- Upload records visible in My Files
- File saved with unique randomized stored name

### SQLite Checks

```sql
SELECT id, user_id, original_filename, stored_filename, file_type, file_size, is_safe, uploaded_at
FROM file_uploads
ORDER BY id DESC
LIMIT 20;
```

```sql
SELECT id, user_id, event_type, event_status, details, created_at
FROM activity_logs
WHERE event_type IN ('file_uploaded','upload_blocked_extension')
ORDER BY id DESC
LIMIT 20;
```

Also check filesystem:

```bash
ls -lah uploads
```

---

## Module E — Security Logs & Dashboard (Phase 8)

### UI Test Steps
1. Login as normal user:
   - open `/security/my-activity`
2. Try `/security/dashboard` as normal user (should be forbidden)
3. Promote one user to admin (`is_admin=True`)
4. Login as admin and open `/security/dashboard`
5. Test filters:
   - `?level=warning`
   - `?event=login_failed`

### Expected
- Users see only own logs in my-activity
- Non-admin blocked from dashboard (403)
- Admin sees all logs + summary metrics

### SQLite Checks

```sql
SELECT id, username, email, is_admin
FROM users
ORDER BY id DESC
LIMIT 20;
```

```sql
SELECT id, user_id, event_type, event_status, ip_address, created_at
FROM activity_logs
ORDER BY id DESC
LIMIT 50;
```

---

## Module F — Password Recovery (Phase 9)

### UI Test Steps
1. Logout
2. Go to `/forgot-password`
3. Enter registered email
4. Copy demo OTP shown in flash
5. Go to `/reset-password`
6. Submit email + OTP + new password
7. Login with new password

### Expected
- OTP generated and expires after set time
- Reset succeeds with valid OTP
- Reset fails with invalid/expired OTP
- Password hash updates

### SQLite Checks

```sql
SELECT id, user_id, otp_code, purpose, is_used, expires_at, created_at
FROM recovery_otps
ORDER BY id DESC
LIMIT 20;
```

```sql
SELECT id, user_id, event_type, event_status, details, created_at
FROM activity_logs
WHERE event_type LIKE 'password_reset%'
ORDER BY id DESC
LIMIT 20;
```

---

## Module G — Ethical Hacking Simulations (Phase 10)

### UI Test Steps
1. Login
2. Go to `/security/simulations/sqli`
3. Submit payload: `' OR '1'='1 --`
4. Submit benign payload: `hello`
5. Go to `/security/simulations/bruteforce`
6. Test attempts `3` and `8`
7. Go to `/security/simulations/history`

### Expected
- Suspicious SQLi payload flagged
- Benign payload not flagged
- Brute-force threshold behavior shown
- History captures all simulation attempts

### SQLite Checks

```sql
SELECT id, user_id, attack_type, payload, blocked, notes, created_at
FROM attack_simulation_logs
ORDER BY id DESC
LIMIT 30;
```

```sql
SELECT id, user_id, event_type, event_status, details, created_at
FROM activity_logs
WHERE event_type IN ('sqli_simulation_executed','bruteforce_simulation_executed')
ORDER BY id DESC
LIMIT 30;
```

---

## Module H — Privacy Analyzer (Phase 11)

> Depending on your current stable version, this may log through `activity_logs` (safe fallback).

### UI Test Steps
1. Login
2. Go to `/privacy/analyzer`
3. Submit high-risk combination (all checkboxes + public visibility)
4. Submit low-risk combination (none + private)
5. Open `/privacy/dashboard`

### Expected
- Risk score + level displayed
- Dashboard shows recent analyzer events
- Logs created

### SQLite Checks (fallback version)

```sql
SELECT id, user_id, event_type, event_status, details, created_at
FROM activity_logs
WHERE event_type='privacy_risk_analyzed'
ORDER BY id DESC
LIMIT 30;
```

If your schema supports dedicated privacy tables, also test those accordingly.

---

## 4) Quick “Everything Working” Smoke Test

Run this sequence in browser:

1. Register 2 users
2. Login user A
3. Create a post
4. Send encrypted message to user B
5. Upload allowed + blocked file
6. Run SQLi and brute-force simulations
7. Run privacy analyzer
8. View my activity
9. Login as admin and inspect security dashboard

If all pass, the system is end-to-end functional.

---

## 5) Common Errors + Fix Direction

- **TypeError invalid keyword argument (model fields):**  
  Route uses column names not present in model. Align route args with actual model columns.

- **TemplateNotFound:**  
  Missing file in `app/templates/...`

- **404 route missing:**  
  Route not added to `routes.py` or app not restarted.

- **Dashboard link not visible:**  
  `base.html` missing link or user is not admin.

- **No DB changes visible:**  
  Wrong DB path or transaction not committed.

---

## 6) Useful Admin Promotion (One-Time)

```bash
python
```

```python
from app import create_app, db
from app.models import User

app = create_app()
with app.app_context():
    u = User.query.filter_by(email="your_email@example.com").first()
    u.is_admin = True
    db.session.commit()
    print("Admin set:", u.email, u.is_admin)
```

Logout/Login again.

---

## 7) Final Note

For demos, always show **both UI behavior and DB evidence** (SQLite query results).  
That proves not only front-end visibility but also persistent backend correctness.