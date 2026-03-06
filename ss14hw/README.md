# Flask session auth app

Small Flask app with:

- session-based authentication (stores `user_id` in the session)
- password hashing via `werkzeug.security`
- routes for register/sign-up, login, and logout

## Setup (Windows PowerShell)

Create a virtual environment and install deps:

```powershell
cd "C:\Users\Админ\Desktop\ss14hw"
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -U pip
py -m pip install -r requirements.txt
```

Set a secret key (recommended) and run:

```powershell
$env:FLASK_SECRET_KEY="change-me-to-a-random-long-value"
py app.py
```

Open `http://127.0.0.1:5000`.

## Notes

- SQLite DB is created at `instance/app.db`.
- Logout is **POST-only** and protected with a basic CSRF token.
