"""
Optional DB reset/init helper for development.
Usage:
    python -m app.db_init
"""
from app import create_app, db

app = create_app()

with app.app_context():
    db.drop_all()
    db.create_all()
    print("✅ Database reset complete.")