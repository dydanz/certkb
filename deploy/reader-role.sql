-- SPDX-License-Identifier: AGPL-3.0-or-later
-- SELECT-only role for the certkb query server (run as the admin role after
-- `certkb migrate`). The server also sets default_transaction_read_only, but a
-- role without write grants is the control that holds if that setting is
-- bypassed.
CREATE ROLE certkb_reader LOGIN PASSWORD :'reader_password';
GRANT CONNECT ON DATABASE certkb TO certkb_reader;
GRANT USAGE ON SCHEMA public TO certkb_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO certkb_reader;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO certkb_reader;
ALTER ROLE certkb_reader SET default_transaction_read_only = on;
