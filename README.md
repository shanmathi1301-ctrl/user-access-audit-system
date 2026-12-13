# User Access Audit and Login Activity Monitoring System

A Flask + SQLite academic project for user registration, authentication, role-based access, login monitoring, and audit trails.

## Features
- User registration and login with Werkzeug password hashing
- Admin and standard-user roles
- Admin dashboard with user and login statistics
- Successful and failed login tracking
- IP address, browser user-agent, and timestamp logging
- Audit trail for registration, login, logout, and admin account changes
- Admin user management (change role / activate / deactivate)
- CSRF protection on forms

## Requirements
- Python 3.9 or newer
- pip

## Run locally

1. Extract the ZIP file and open a terminal in the project folder.
2. Create and activate a virtual environment:

   **Windows**
   ```bash
   python -m venv venv
   venv\Scripts\activate
   ```

   **macOS / Linux**
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```

3. Install packages:
   ```bash
   pip install -r requirements.txt
   ```

4. Start the application:
   ```bash
   python app.py
   ```

5. Open http://127.0.0.1:5000 in your browser.

## First administrator login
- Username: `admin`
- Password: `Admin@123`

Change this demo password immediately after your first login by replacing the seeded password or adding a password-change feature before using the app beyond a local demonstration. The database is created automatically on first run.

## GitHub upload

1. Create a new empty repository on GitHub (for example `user-access-audit-system`).
2. Extract this ZIP.
3. Open a terminal in the extracted folder and run:

   ```bash
   git init
   git add .
   git commit -m "Initial user access audit system"
   git branch -M main
   git remote add origin https://github.com/YOUR-USERNAME/user-access-audit-system.git
   git push -u origin main
   ```

Replace `YOUR-USERNAME` with your GitHub username. Do not upload the generated database, virtual environment, or secret keys.

## Important security notes
This is a learning/demo application, not a production identity-management system. Before production use, set a strong random `SECRET_KEY` environment variable, use HTTPS, configure trusted proxy handling, add rate limiting and account lockout, use a production WSGI server, and review authorization and logging policies. The built-in IP address is the direct peer address seen by Flask; it may be a proxy address when deployed behind a reverse proxy.

## Database tables
- `users`: account credentials (password hashes), roles, and active status
- `login_activity`: every login attempt and its result
- `audit_logs`: important account and access events
