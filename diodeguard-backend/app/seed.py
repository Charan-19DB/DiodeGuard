from sqlalchemy.orm import Session

from app.security import hash_password
from models.db_models import User


def seed_database(db: Session) -> None:
    """Seed only authentication accounts; telemetry tables remain empty until real flows arrive."""
    if not db.query(User).filter(User.username == "admin").first():
        db.add(
            User(
                username="admin",
                full_name="DiodeGuard Administrator",
                hashed_password=hash_password("admin123"),
                role="admin",
                is_active=True,
            )
        )

    if not db.query(User).filter(User.username == "analyst").first():
        db.add(
            User(
                username="analyst",
                full_name="SOC Analyst",
                hashed_password=hash_password("analyst123"),
                role="analyst",
                is_active=True,
            )
        )
    db.commit()
