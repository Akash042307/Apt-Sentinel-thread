-- APT Sentinel PostgreSQL Initialization Script
-- Creates default RBAC roles and ensures UTF-8 / timezone readiness.
-- Schema DDL is managed by Alembic migrations in database/migrations/.

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = 'roles') THEN
        INSERT INTO roles (name, description, permissions, created_at, updated_at)
        VALUES
            ('Super Administrator', 'Full platform, RBAC, containment, and PHP Admin Portal privileges', '{"all": true, "admin_portal": true, "contain_host": true, "manage_users": true}'::jsonb, NOW(), NOW()),
            ('Security Administrator', 'Containment approval, rule tuning, integration configuration, and triage', '{"admin_portal": true, "contain_host": true, "manage_integrations": true, "triage": true}'::jsonb, NOW(), NOW()),
            ('Security Analyst', 'Live monitoring, investigation, ML analysis, AI copilot, and incident notes', '{"triage": true, "investigate": true, "run_ml": true, "use_ai": true}'::jsonb, NOW(), NOW()),
            ('Read-Only Viewer', 'Read-only access to dashboards, alerts, and reports', '{"read_only": true}'::jsonb, NOW(), NOW())
        ON CONFLICT (name) DO NOTHING;
    END IF;
END $$;
