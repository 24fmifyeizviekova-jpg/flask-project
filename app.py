import sqlite3
import os
from flask import Flask, render_template, request, redirect, url_for, g, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
# Ключ підпису сесій.
app.secret_key = os.environ.get('FLASK_SECRET_KEY') or os.urandom(32)
app.config['DATABASE'] = os.path.join(app.root_path, 'app.db')

def get_db():
    # Підключення зберігається у контексті запиту.
    if 'db' not in g:
        g.db = sqlite3.connect(app.config['DATABASE'])
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(error):
    # Закриття з’єднання наприкінці запиту.
    db = g.pop('db', None)
    if db is not None:
        db.close()

def init_db():
    with app.app_context():
        db = get_db()
        with open(os.path.join(app.root_path, 'schema.sql'), mode='r', encoding='utf-8') as f:
            db.cursor().executescript(f.read())
        columns = {row['name'] for row in db.execute('PRAGMA table_info(user)')}
        if 'password' in columns and 'password_hash' not in columns:
            db.execute('ALTER TABLE user RENAME COLUMN password TO password_hash')
        db.commit()

init_db()

@app.before_request
def load_logged_in_user():
    user_id = session.get('user_id')
    if user_id is None:
        g.user = None
    else:
        g.user = get_db().execute('SELECT * FROM user WHERE id = ?', (user_id,)).fetchone()

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/register', methods=('GET', 'POST'))
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        if not username or not password:
            return 'Помилка: Необхідно ввести логін та пароль.', 400
        db = get_db()
        try:
            db.execute('INSERT INTO user (username, password_hash) VALUES (?, ?)',
                       (username, generate_password_hash(password)))
            db.commit()
        except sqlite3.IntegrityError:
            return 'Ім’я користувача вже зайняте.', 409
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=('GET', 'POST'))
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        user = get_db().execute('SELECT * FROM user WHERE username = ?', (username,)).fetchone()
        if user is None or not check_password_hash(user['password_hash'], password):
            return 'Невірний логін або пароль.', 401
        session.clear()
        session['user_id'] = user['id']
        return redirect(url_for('index'))
    return render_template('login.html')

if __name__ == '__main__':
    app.run(debug=True)
