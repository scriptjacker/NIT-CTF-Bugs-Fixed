from flask import Flask, render_template, redirect, url_for, request, session, Response

from app import app
from app.db import db
from app.models import User

import hashlib


@app.after_request
def add_header(response):
    # FIX: Correct parameter name (was 'request', shadowing the flask request object)
    response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'
    # FIX: Added security headers
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    return response


class SessionError(Exception):
    def __init__(self, message='Session verification failed.'):
        self.message = message
        super().__init__(self.message)


def verify_session():
    user = User.query.filter_by(username=session.get('username')).first()
    if user:
        user_password_hashed = hashlib.pbkdf2_hmac(
            'sha256', user.password.encode(), app.secret_key.encode(), 100000
        ).hex()
        if session.get('password_hash') == user_password_hashed:
            session['user_id'] = user.id
            return True
        else:
            raise SessionError(message='Wrong password.')
    else:
        raise SessionError(message='Invalid username.')


@app.route('/')
def index():
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    # FIX: Removed debug mode that could expose session contents

    if request.method == 'GET':
        return render_template('login.html')
    elif request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')

        # FIX: Do not store raw username/password_hash in session before verifying
        # Look up user first, then set session only on success
        user = User.query.filter_by(username=username).first()
        if user:
            candidate_hash = hashlib.pbkdf2_hmac(
                'sha256', password.encode(), app.secret_key.encode(), 100000
            ).hex()
            stored_hash = hashlib.pbkdf2_hmac(
                'sha256', user.password.encode(), app.secret_key.encode(), 100000
            ).hex()
            if candidate_hash == stored_hash:
                session.clear()
                session['username'] = username
                session['password_hash'] = stored_hash
                session['user_id'] = user.id
                return redirect(url_for('dashboard'))

        # Generic error — do not reveal whether username or password was wrong
        return render_template('login.html', error='Invalid credentials.')


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


@app.route('/admin_panel')
def admin_panel():
    try:
        verify_session()
    except SessionError as e:
        return render_template('login.html', error=e.message)

    # FIX: Check is_admin flag before rendering admin panel
    user = User.query.filter_by(username=session.get('username')).first()
    if not user or not user.is_admin:
        return render_template('dashboard.html', error_message='Only administrator users can open this section.')

    return render_template('admin_panel.html')


@app.route('/dashboard')
def dashboard():
    try:
        verify_session()
    except SessionError as e:
        return render_template('login.html', error=e.message)

    return render_template('dashboard.html')


@app.route('/wifi_settings', methods=['GET', 'POST'])
def wifi_settings():
    try:
        verify_session()
    except SessionError as e:
        return render_template('login.html', error=e.message)

    # FIX: Removed SSRF-enabling curl call that fetches internal service URLs.
    # The wifi chipset status is no longer fetched from user-reachable routes.

    if request.method == 'GET':
        return render_template('wifi_settings.html')
    elif request.method == 'POST':
        return render_template(
            'wifi_settings.html',
            error_message='Settings can not be changed, the WiFi chipset is still booting.'
        )
