from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import inspect
from sqlalchemy.engine import Engine

db = SQLAlchemy()


def upgrade_user_schema(engine: Engine) -> None:
    columns = {column["name"] for column in inspect(engine).get_columns(User.__tablename__)}
    missing = {
        "display_name": "VARCHAR(80) NOT NULL DEFAULT ''",
        "is_active": "BOOLEAN NOT NULL DEFAULT 1",
        "session_version": "INTEGER NOT NULL DEFAULT 0",
    }
    missing = {name: definition for name, definition in missing.items() if name not in columns}
    if not missing:
        return
    if engine.dialect.name != "sqlite":
        raise RuntimeError("The user account schema changed; apply a database migration before startup.")
    with engine.begin() as connection:
        for name, definition in missing.items():
            connection.exec_driver_sql(
                f'ALTER TABLE "{User.__tablename__}" ADD COLUMN "{name}" {definition}'
            )


def upgrade_audit_schema(engine: Engine) -> None:
    columns = {
        column["name"]
        for column in inspect(engine).get_columns(AuditEntry.__tablename__)
    }
    if "user_id" not in columns:
        if engine.dialect.name != "sqlite":
            raise RuntimeError("The audit ownership schema changed; apply a database migration before startup.")
        with engine.begin() as connection:
            connection.exec_driver_sql(
                f'ALTER TABLE "{AuditEntry.__tablename__}" ADD COLUMN "user_id" INTEGER'
            )
    if engine.dialect.name == "sqlite":
        with engine.begin() as connection:
            connection.exec_driver_sql(
                f'CREATE INDEX IF NOT EXISTS "ix_{AuditEntry.__tablename__}_user_id" '
                f'ON "{AuditEntry.__tablename__}" ("user_id")'
            )


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(40), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(30), nullable=False)
    display_name = db.Column(db.String(80), nullable=False, default="", server_default="")
    is_active = db.Column(db.Boolean, nullable=False, default=True, server_default="1")
    session_version = db.Column(db.Integer, nullable=False, default=0, server_default="0")


class AuditEntry(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, nullable=True, index=True)
    created = db.Column(db.String(40), default=lambda: datetime.now(timezone.utc).isoformat())
    role = db.Column(db.String(30), nullable=False)
    status = db.Column(db.String(10), nullable=False)
    prompt = db.Column(db.Text, nullable=False)    # redacted only
    response = db.Column(db.Text, nullable=False)  # redacted only
    vault = db.Column(db.LargeBinary)
    prev_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), nullable=False)


class UsedPromptReviewNonce(db.Model):
    nonce_hash = db.Column(db.String(64), primary_key=True)
    expires_at = db.Column(db.Integer, nullable=False, index=True)
