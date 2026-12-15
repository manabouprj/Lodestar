-- LODESTAR: run the application as a login that can touch only its own database.
-- Managed PostgreSQL (Azure Flexible Server, Amazon RDS, Cloud SQL) gives the admin / master user rights over
-- every database on the server; the application does not need them.
--
-- Run once as the admin, connected to the lodestar database:
--   psql "host=<server> dbname=lodestar user=<admin> sslmode=require" \
--        -v app_user=lodestar_app -v app_password="$(openssl rand -base64 32)" -f deploy/sql/least-privilege.sql
-- then point LODESTAR_DB_USER / LODESTAR_DB_PASSWORD (Key Vault, Secrets Manager, Secret Manager) at the new login
-- and restart the API and scheduler. LODESTAR creates and migrates its own tables, so the login owns the schema.
--
-- Cloud SQL: create the user with `gcloud sql users create` instead (Terraform already did: lodestar_app) and run
-- only the part after "-- grants"; then REVOKE cloudsqlsuperuser FROM lodestar_app as the postgres user.

\set ON_ERROR_STOP on
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION',
              :'app_user', :'app_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user') \gexec

-- grants
REVOKE ALL ON DATABASE lodestar FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE lodestar TO :"app_user";
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO :"app_user";
-- tables created earlier by the admin (an existing deployment) move to the application login
SELECT format('ALTER TABLE public.%I OWNER TO %I', tablename, :'app_user')
FROM pg_tables WHERE schemaname = 'public' \gexec
SELECT format('ALTER SEQUENCE public.%I OWNER TO %I', sequencename, :'app_user')
FROM pg_sequences WHERE schemaname = 'public' \gexec
