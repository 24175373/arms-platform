from flask import Flask, request, jsonify, session, redirect, render_template_string
import mysql.connector
import os
import logging
import time

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'insecure-default-key')
LAB_MODE = os.environ.get('ARMS_LAB_MODE', 'hardened').lower()
if LAB_MODE not in ('baseline', 'hardened'):
    raise ValueError('ARMS_LAB_MODE must be baseline or hardened')

# Configure application logging
os.makedirs('/var/log/webapp', exist_ok=True)

class RequestFormatter(logging.Formatter):
    def format(self, record):
        record.remote_addr = request.remote_addr if request else 'N/A'
        return super().format(record)

handler = logging.FileHandler('/var/log/webapp/app.log')
handler.setFormatter(RequestFormatter('%(asctime)s|%(levelname)s|%(message)s|%(remote_addr)s'))
app.logger.addHandler(handler)
app.logger.setLevel(logging.INFO)


def get_db():
    retries = 5
    while retries > 0:
        try:
            return mysql.connector.connect(
                host=os.environ.get('DB_HOST', 'db'),
                user=os.environ.get('DB_USER', 'appuser'),
                password=os.environ.get('DB_PASS', 'apppass123'),
                database=os.environ.get('DB_NAME', 'armsdb')
            )
        except mysql.connector.Error:
            retries -= 1
            time.sleep(3)
    return None


# ── PUBLIC ROUTES ──

@app.route('/')
def index():
    app.logger.info(f"Homepage accessed|{request.remote_addr}")
    return render_template_string('''
    <html><head><title>ARMS Corp - Employee Portal</title></head>
    <body>
        <h1>Welcome to ARMS Corp Employee Portal</h1>
        <p><a href="/login">Login</a></p>
        <p><a href="/status">System Status</a></p>
    </body></html>
    ''')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        app.logger.info(f"Login attempt|user={username}|{request.remote_addr}")

        db = get_db()
        if db:
            cursor = db.cursor(dictionary=True)
            cursor.execute("SELECT * FROM users WHERE username=%s AND password=%s", (username, password))
            user = cursor.fetchone()
            db.close()
            if user:
                session['user'] = user['username']
                session['role'] = user['role']
                app.logger.info(f"Login successful|user={username}|role={user['role']}|{request.remote_addr}")
                return redirect('/dashboard')
            else:
                app.logger.warning(f"Login failed|user={username}|{request.remote_addr}")
                return "Invalid credentials", 401

    return render_template_string('''
    <html><head><title>Login - ARMS Corp</title></head>
    <body>
        <h2>Employee Login</h2>
        <form method="POST">
            <label>Username:</label><br><input type="text" name="username"><br>
            <label>Password:</label><br><input type="password" name="password"><br><br>
            <button type="submit">Login</button>
        </form>
    </body></html>
    ''')


@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect('/login')
    app.logger.info(f"Dashboard accessed|user={session['user']}|{request.remote_addr}")
    return render_template_string('''
    <html><body>
        <h2>Dashboard - Welcome {{ user }}</h2>
        <p>Role: {{ role }}</p>
        <p><a href="/documents">Company Documents</a></p>
        <p><a href="/logout">Logout</a></p>
    </body></html>
    ''', user=session['user'], role=session.get('role', 'unknown'))


@app.route('/documents')
def documents():
    if 'user' not in session:
        return redirect('/login')
    app.logger.info(f"Documents page accessed|user={session['user']}|{request.remote_addr}")
    db = get_db()
    docs = []
    if db:
        cursor = db.cursor(dictionary=True)
        cursor.execute("SELECT id, title, classification FROM documents")
        docs = cursor.fetchall()
        db.close()
    doc_list = ''.join([f'<li>{d["title"]} [{d["classification"]}] '
                        f'<a href="/documents/download/{d["id"]}">Download</a></li>' for d in docs])
    return render_template_string(f'''
    <html><body>
        <h2>Company Documents</h2><ul>{doc_list}</ul>
        <p><a href="/dashboard">Back</a></p>
    </body></html>''')


@app.route('/documents/download/<int:doc_id>')
def download_doc(doc_id):
    if 'user' not in session:
        return redirect('/login')
    app.logger.info(f"Document download|doc_id={doc_id}|user={session['user']}|{request.remote_addr}")
    return jsonify({"status": "downloaded", "doc_id": doc_id, "user": session['user']})


@app.route('/logout')
def logout():
    user = session.get('user', 'unknown')
    app.logger.info(f"Logout|user={user}|{request.remote_addr}")
    session.clear()
    return redirect('/')


@app.route('/status')
def status():
    app.logger.info(f"Status page accessed|{request.remote_addr}")
    return jsonify({"status": "running", "version": "1.0.0", "database": "connected"})


# ── ADMIN ROUTES — HARDENED ──

@app.route('/admin')
def admin_panel():
    app.logger.warning(f"Admin panel accessed|user={session.get('user', 'NONE')}|{request.remote_addr}")
    if LAB_MODE == 'hardened' and ('user' not in session or session.get('role') != 'admin'):
        app.logger.warning(f"Admin access DENIED|user={session.get('user','NONE')}|{request.remote_addr}")
        return "Access Denied", 403
    db = get_db()
    users = []
    if db:
        cursor = db.cursor(dictionary=True)
        cursor.execute("SELECT id, username, role FROM users")
        users = cursor.fetchall()
        db.close()
    user_list = ''.join([f'<li>{u["username"]} - {u["role"]}</li>' for u in users])
    return render_template_string(f'''
    <html><body>
        <h2>Admin Panel</h2><h3>All Users:</h3><ul>{user_list}</ul>
        <p><a href="/admin/export">Export All Data</a></p>
    </body></html>''')


@app.route('/admin/export')
def admin_export():
    app.logger.warning(f"Admin data export|user={session.get('user', 'NONE')}|{request.remote_addr}")
    if LAB_MODE == 'hardened' and ('user' not in session or session.get('role') != 'admin'):
        app.logger.warning(f"Admin export DENIED|user={session.get('user','NONE')}|{request.remote_addr}")
        return "Access Denied", 403
    db = get_db()
    data = {"users": [], "documents": []}
    if db:
        cursor = db.cursor(dictionary=True)
        cursor.execute("SELECT id, username, role FROM users")
        data["users"] = cursor.fetchall()
        cursor.execute("SELECT * FROM documents")
        data["documents"] = cursor.fetchall()
        db.close()
    return jsonify(data)


@app.route('/api/health')
def health():
    return jsonify({"healthy": True})


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
