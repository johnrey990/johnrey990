from flask import Flask, request, jsonify, render_template_string
import sqlite3
import hashlib
import hmac
import os
import time
from functools import wraps
from collections import defaultdict

app = Flask(__name__)

# Rate limiting storage
login_attempts = defaultdict(list)
MAX_ATTEMPTS = 5
TIME_WINDOW = 300  # 5 minutes

# Database setup with indexes for better performance
def init_db():
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            password TEXT,
            email TEXT
        )
    ''')
    # FIXED: Add indexes for better search performance
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_username ON users(username)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_email ON users(email)')
    conn.commit()
    conn.close()

# Fixed: Secure password hashing
def hash_password(password):
    # FIXED: Using SHA-256 with salt for secure password hashing
    salt = os.urandom(32)
    pwdhash = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100000)
    return salt + pwdhash

def verify_password(stored_password, provided_password):
    salt = stored_password[:32]
    stored_hash = stored_password[32:]
    pwdhash = hashlib.pbkdf2_hmac('sha256', provided_password.encode('utf-8'), salt, 100000)
    # Use constant-time comparison to avoid timing attacks
    return hmac.compare_digest(pwdhash, stored_hash)

# Fixed: Secure database queries with prepared statements
def get_user_by_username(username):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    # FIXED: Using prepared statement to prevent SQL injection
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    user = cursor.fetchone()
    conn.close()
    return user

# Fixed: Added input validation and security checks
def validate_email(email):
    import re
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

def validate_password(password):
    if len(password) < 8:
        return False, "Password must be at least 8 characters long"
    if not any(c.isupper() for c in password):
        return False, "Password must contain at least one uppercase letter"
    if not any(c.islower() for c in password):
        return False, "Password must contain at least one lowercase letter"
    if not any(c.isdigit() for c in password):
        return False, "Password must contain at least one digit"
    return True, "Valid password"

def register_user(username, password, email):
    if not username or not password or not email:
        return False, "All fields are required"
    
    # FIXED: Added password strength validation
    is_valid, message = validate_password(password)
    if not is_valid:
        return False, message
    
    # FIXED: Added email format validation
    if not validate_email(email):
        return False, "Invalid email format"
    
    hashed_password = hash_password(password)
    
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO users (username, password, email) VALUES (?, ?, ?)",
            (username, hashed_password, email)
        )
        conn.commit()
        return True, "User registered successfully"
    except sqlite3.IntegrityError:
        return False, "Username already exists"
    finally:
        conn.close()

# Fixed: Efficient and secure authentication
def authenticate_user(username, password):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    # FIXED: Use prepared statement and fetch only the specific user
    cursor.execute("SELECT password FROM users WHERE username = ?", (username,))
    result = cursor.fetchone()
    conn.close()
    
    if result:
        # FIXED: Use secure password verification with salt
        return verify_password(result[0], password)
    return False

# Rate limiting decorator
def rate_limit(max_attempts, time_window):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            client_ip = request.remote_addr
            current_time = time.time()
            
            # Clean old attempts
            login_attempts[client_ip] = [
                attempt_time for attempt_time in login_attempts[client_ip]
                if current_time - attempt_time < time_window
            ]
            
            # Check if rate limit exceeded
            if len(login_attempts[client_ip]) >= max_attempts:
                return jsonify({'message': 'Too many login attempts. Please try again later.'}), 429
            
            # Record this attempt
            login_attempts[client_ip].append(current_time)
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator

# Fixed: Added rate limiting to prevent brute force attacks
@app.route('/login', methods=['POST'])
@rate_limit(MAX_ATTEMPTS, TIME_WINDOW)
def login():
    data = request.get_json(silent=True) or {}
    username = data.get('username')
    password = data.get('password')
    if not username or not password:
        return jsonify({'message': 'Username and password are required'}), 400
    
    if authenticate_user(username, password):
        # Clear failed attempts on successful login
        client_ip = request.remote_addr
        login_attempts[client_ip] = []
        return jsonify({'message': 'Login successful'})
    else:
        return jsonify({'message': 'Invalid credentials'}), 401

@app.route('/register', methods=['POST'])
def register():
    data = request.get_json(silent=True) or {}
    username = data.get('username')
    password = data.get('password')
    email = data.get('email')
    
    success, message = register_user(username, password, email)
    if success:
        return jsonify({'message': message})
    else:
        return jsonify({'message': message}), 400

# Fixed: Correct user listing
@app.route('/users', methods=['GET'])
def list_users():
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute("SELECT username, email FROM users")
    users = cursor.fetchall()
    conn.close()
    
    # FIXED: Correctly returning username and email (not password)
    return jsonify({'users': [{'username': user[0], 'email': user[1]} for user in users]})

# Performance issue - Inefficient search
@app.route('/search', methods=['GET'])
def search_users():
    query = request.args.get('q', '')
    if not query:
        return jsonify({'users': []})
    
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    # Optimize for index usage by doing prefix matching
    prefix = f"{query}%"
    cursor.execute(
        "SELECT username, email FROM users WHERE username LIKE ? OR email LIKE ?",
        (prefix, prefix),
    )
    users = cursor.fetchall()
    conn.close()
    
    return jsonify({'users': [{'username': user[0], 'email': user[1]} for user in users]})

if __name__ == '__main__':
    init_db()
    debug_enabled = os.environ.get('FLASK_DEBUG', '').lower() in ('1', 'true', 'yes')
    app.run(debug=debug_enabled)
