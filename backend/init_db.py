#!/usr/bin/env python3
"""
Database initialization script
Creates all tables and an initial admin user
"""
import asyncio
import sys
from pathlib import Path

# Add parent directory to path to import app modules
sys.path.insert(0, str(Path(__file__).parent))

from app.db.session import engine, Base
from app.models import user, alert, investigation, report, log_entry
from app.models.user import User
from app.core.security import get_password_hash
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker


async def init_database():
    """Initialize database and create tables"""
    print("Initializing database...")

    async with engine.begin() as conn:
        # Drop all tables (for fresh start)
        print("Dropping existing tables...")
        await conn.run_sync(Base.metadata.drop_all)

        # Create all tables
        print("Creating tables...")
        await conn.run_sync(Base.metadata.create_all)

    print("✓ Database tables created successfully")


async def create_admin_user():
    """Create initial admin user"""
    print("\nCreating admin user...")

    AsyncSessionLocal = async_sessionmaker(
        engine,
        class_=AsyncSession,
        expire_on_commit=False
    )

    async with AsyncSessionLocal() as session:
        # Create admin user
        admin = User(
            username="admin",
            email="admin@siem.local",
            hashed_password=get_password_hash("admin123"),  # Change this password in production!
            full_name="System Administrator",
            is_active=True,
            is_superuser=True
        )

        session.add(admin)
        await session.commit()

        print("✓ Admin user created successfully")
        print("\n" + "="*60)
        print("  Admin Credentials:")
        print("  Username: admin")
        print("  Password: admin123")
        print("  Email: admin@siem.local")
        print("="*60)
        print("\n⚠ IMPORTANT: Change the admin password after first login!")


async def main():
    """Main function"""
    print("="*60)
    print("  SIEM Database Initialization")
    print("="*60)

    try:
        await init_database()
        await create_admin_user()

        print("\n✓ Database initialization complete!")
        print("\nYou can now start the backend server with:")
        print("  cd backend")
        print("  uvicorn app.main:app --reload --host 0.0.0.0 --port 8000")

    except Exception as e:
        print(f"\n❌ Error during initialization: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
