from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from app.db import db
from app.models import User

from flask_session.sqlalchemy import SqlAlchemySessionInterface

import random
import string
import secrets
import hashlib


app = Flask(__name__)

# Use a strong, randomly-generated secret key (not a hardcoded default)
app.secret_key = secrets.token_hex(32)

# MySQL configurations
app.config['SQLALCHEMY_DATABASE_URI'] = 'mysql+pymysql://root:hrs_admin_router@db/database'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
# FIX: Removed READ UNCOMMITTED isolation level (allows dirty reads / race conditions)
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {'isolation_level': 'READ COMMITTED'}

# Create the database tables
db.init_app(app)
app.app_context().push()
db.create_all()


# Server-side Session
app.session_interface = SqlAlchemySessionInterface(app=app, client=db, table='mysessions')


# FIX: Removed the hardcoded test:test account.
# Only create admin if it does not exist.
admin = User.query.filter_by(username='admin').first()
if not admin:
    admin = User(
        username='admin',
        password=hashlib.pbkdf2_hmac(
            'sha256',
            secrets.token_hex(32).encode(),
            app.secret_key.encode(),
            100000
        ).hex(),
        name='Administrator',
        lastname='',
        email='admin@example.com',
        is_admin=True
    )
    db.session.add(admin)
    db.session.commit()

# Include routes
from app import routes
