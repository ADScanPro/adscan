-- ADScan Web - Database Initialization Script
-- This script runs automatically when the PostgreSQL container is first created

-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Create the database if it doesn't exist (usually created by POSTGRES_DB env var)
-- This is a safeguard

-- The actual tables will be created by SQLAlchemy/Alembic migrations
-- This script just ensures the basic PostgreSQL setup is correct

-- Grant all privileges to the adscan user
GRANT ALL PRIVILEGES ON DATABASE adscan TO adscan;

-- Log that initialization is complete
DO $$
BEGIN
    RAISE NOTICE 'ADScan database initialized successfully';
END $$;
