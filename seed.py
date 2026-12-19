"""Create missing role accounts and print newly generated passwords once."""
import secrets

from werkzeug.security import generate_password_hash

from app import app
from models import User, db
from security.policy import ROLES

with app.app_context():
    for role in ROLES:
        if User.query.filter_by(role=role, is_active=True).first():
            continue
        username = role
        if User.query.filter_by(username=username).first():
            username = f"{role}-setup"
        password = secrets.token_urlsafe(9)
        db.session.add(User(
            username=username,
            role=role,
            display_name=role.replace("_", " ").title(),
            password_hash=generate_password_hash(password),
        ))
        print(f"{username:24} {password}")
    db.session.commit()
