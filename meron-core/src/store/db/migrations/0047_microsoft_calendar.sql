-- Microsoft Calendar OAuth grants (shared by Microsoft Graph services for an address)
-- and device-local exclusion of Microsoft calendar accounts from device sync triggers.
CREATE TABLE IF NOT EXISTS microsoft_grants (
  email TEXT PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  scopes TEXT NOT NULL DEFAULT ''
);

DROP TRIGGER IF EXISTS sync_dav_accounts_delete;
DROP TRIGGER IF EXISTS sync_dav_accounts_insert;
DROP TRIGGER IF EXISTS sync_dav_accounts_update;
DROP TRIGGER IF EXISTS sync_dav_calendars_delete;
DROP TRIGGER IF EXISTS sync_dav_calendars_insert;
DROP TRIGGER IF EXISTS sync_dav_calendars_update;

CREATE TRIGGER sync_dav_accounts_delete AFTER DELETE ON dav_accounts
             WHEN (SELECT applying FROM sync_state) = 0 AND ((1) AND (COALESCE(json_extract(CASE WHEN json_valid(OLD.json) THEN OLD.json END, '$.google'), 0) = 0 AND COALESCE(json_extract(CASE WHEN json_valid(OLD.json) THEN OLD.json END, '$.microsoft'), 0) = 0))
             BEGIN
                 INSERT INTO sync_changes (source, row_key, deleted) VALUES ('dav_accounts', OLD.id, 1);
             END;

CREATE TRIGGER sync_dav_accounts_insert AFTER INSERT ON dav_accounts
             WHEN (SELECT applying FROM sync_state) = 0 AND ((1) AND (COALESCE(json_extract(CASE WHEN json_valid(NEW.json) THEN NEW.json END, '$.google'), 0) = 0 AND COALESCE(json_extract(CASE WHEN json_valid(NEW.json) THEN NEW.json END, '$.microsoft'), 0) = 0))
             BEGIN
                 INSERT INTO sync_changes (source, row_key, deleted) VALUES ('dav_accounts', NEW.id, 0);
             END;

CREATE TRIGGER sync_dav_accounts_update AFTER UPDATE OF id, json, server_url, username, display_name ON dav_accounts
             WHEN (SELECT applying FROM sync_state) = 0 AND (
                 (((1) AND (COALESCE(json_extract(CASE WHEN json_valid(OLD.json) THEN OLD.json END, '$.google'), 0) = 0 AND COALESCE(json_extract(CASE WHEN json_valid(OLD.json) THEN OLD.json END, '$.microsoft'), 0) = 0)) AND (NOT ((1) AND (COALESCE(json_extract(CASE WHEN json_valid(NEW.json) THEN NEW.json END, '$.google'), 0) = 0 AND COALESCE(json_extract(CASE WHEN json_valid(NEW.json) THEN NEW.json END, '$.microsoft'), 0) = 0)) OR OLD.id IS NOT NEW.id))
                 OR (((1) AND (COALESCE(json_extract(CASE WHEN json_valid(NEW.json) THEN NEW.json END, '$.google'), 0) = 0 AND COALESCE(json_extract(CASE WHEN json_valid(NEW.json) THEN NEW.json END, '$.microsoft'), 0) = 0)) AND (NOT ((1) AND (COALESCE(json_extract(CASE WHEN json_valid(OLD.json) THEN OLD.json END, '$.google'), 0) = 0 AND COALESCE(json_extract(CASE WHEN json_valid(OLD.json) THEN OLD.json END, '$.microsoft'), 0) = 0)) OR OLD.id IS NOT NEW.id OR OLD.server_url IS NOT NEW.server_url
                     OR OLD.username IS NOT NEW.username
                     OR OLD.display_name IS NOT NEW.display_name
                     OR json_extract(CASE WHEN json_valid(OLD.json) THEN OLD.json END, '$.sync_interval') IS NOT json_extract(CASE WHEN json_valid(NEW.json) THEN NEW.json END, '$.sync_interval')))
             )
             BEGIN
                 INSERT INTO sync_changes (source, row_key, deleted) SELECT 'dav_accounts', OLD.id, 1
                 WHERE ((1) AND (COALESCE(json_extract(CASE WHEN json_valid(OLD.json) THEN OLD.json END, '$.google'), 0) = 0 AND COALESCE(json_extract(CASE WHEN json_valid(OLD.json) THEN OLD.json END, '$.microsoft'), 0) = 0)) AND (NOT ((1) AND (COALESCE(json_extract(CASE WHEN json_valid(NEW.json) THEN NEW.json END, '$.google'), 0) = 0 AND COALESCE(json_extract(CASE WHEN json_valid(NEW.json) THEN NEW.json END, '$.microsoft'), 0) = 0)) OR OLD.id IS NOT NEW.id);
                 INSERT INTO sync_changes (source, row_key, deleted) SELECT 'dav_accounts', NEW.id, 0
                 WHERE ((1) AND (COALESCE(json_extract(CASE WHEN json_valid(NEW.json) THEN NEW.json END, '$.google'), 0) = 0 AND COALESCE(json_extract(CASE WHEN json_valid(NEW.json) THEN NEW.json END, '$.microsoft'), 0) = 0)) AND (NOT ((1) AND (COALESCE(json_extract(CASE WHEN json_valid(OLD.json) THEN OLD.json END, '$.google'), 0) = 0 AND COALESCE(json_extract(CASE WHEN json_valid(OLD.json) THEN OLD.json END, '$.microsoft'), 0) = 0)) OR OLD.id IS NOT NEW.id OR OLD.server_url IS NOT NEW.server_url
                     OR OLD.username IS NOT NEW.username
                     OR OLD.display_name IS NOT NEW.display_name
                     OR json_extract(CASE WHEN json_valid(OLD.json) THEN OLD.json END, '$.sync_interval') IS NOT json_extract(CASE WHEN json_valid(NEW.json) THEN NEW.json END, '$.sync_interval'));
             END;

CREATE TRIGGER sync_dav_calendars_delete AFTER DELETE ON dav_calendars
             WHEN (SELECT applying FROM sync_state) = 0 AND ((1) AND (EXISTS (SELECT 1 FROM dav_accounts AS a WHERE a.id = OLD.account
             AND COALESCE(json_extract(a.json, '$.google'), 0) = 0
             AND COALESCE(json_extract(a.json, '$.microsoft'), 0) = 0)))
             BEGIN
                 INSERT INTO sync_changes (source, row_key, deleted) VALUES ('dav_calendars', OLD.id, 1);
             END;

CREATE TRIGGER sync_dav_calendars_insert AFTER INSERT ON dav_calendars
             WHEN (SELECT applying FROM sync_state) = 0 AND ((1) AND (EXISTS (SELECT 1 FROM dav_accounts AS a WHERE a.id = NEW.account
             AND COALESCE(json_extract(a.json, '$.google'), 0) = 0
             AND COALESCE(json_extract(a.json, '$.microsoft'), 0) = 0)))
             BEGIN
                 INSERT INTO sync_changes (source, row_key, deleted) VALUES ('dav_calendars', NEW.id, 0);
             END;

CREATE TRIGGER sync_dav_calendars_update AFTER UPDATE OF id, account, url, enabled, json ON dav_calendars
             WHEN (SELECT applying FROM sync_state) = 0 AND (
                 (((1) AND (EXISTS (SELECT 1 FROM dav_accounts AS a WHERE a.id = OLD.account
             AND COALESCE(json_extract(a.json, '$.google'), 0) = 0
             AND COALESCE(json_extract(a.json, '$.microsoft'), 0) = 0))) AND (NOT ((1) AND (EXISTS (SELECT 1 FROM dav_accounts AS a WHERE a.id = NEW.account
             AND COALESCE(json_extract(a.json, '$.google'), 0) = 0
             AND COALESCE(json_extract(a.json, '$.microsoft'), 0) = 0))) OR OLD.id IS NOT NEW.id))
                 OR (((1) AND (EXISTS (SELECT 1 FROM dav_accounts AS a WHERE a.id = NEW.account
             AND COALESCE(json_extract(a.json, '$.google'), 0) = 0
             AND COALESCE(json_extract(a.json, '$.microsoft'), 0) = 0))) AND (NOT ((1) AND (EXISTS (SELECT 1 FROM dav_accounts AS a WHERE a.id = OLD.account
             AND COALESCE(json_extract(a.json, '$.google'), 0) = 0
             AND COALESCE(json_extract(a.json, '$.microsoft'), 0) = 0))) OR OLD.id IS NOT NEW.id OR OLD.account IS NOT NEW.account
                     OR OLD.url IS NOT NEW.url
                     OR OLD.enabled IS NOT NEW.enabled
                     OR json_extract(CASE WHEN json_valid(OLD.json) THEN OLD.json END, '$.tasks_enabled') IS NOT json_extract(CASE WHEN json_valid(NEW.json) THEN NEW.json END, '$.tasks_enabled')
                     OR json_extract(CASE WHEN json_valid(OLD.json) THEN OLD.json END, '$.local_color') IS NOT json_extract(CASE WHEN json_valid(NEW.json) THEN NEW.json END, '$.local_color')))
             )
             BEGIN
                 INSERT INTO sync_changes (source, row_key, deleted) SELECT 'dav_calendars', OLD.id, 1
                 WHERE ((1) AND (EXISTS (SELECT 1 FROM dav_accounts AS a WHERE a.id = OLD.account
             AND COALESCE(json_extract(a.json, '$.google'), 0) = 0
             AND COALESCE(json_extract(a.json, '$.microsoft'), 0) = 0))) AND (NOT ((1) AND (EXISTS (SELECT 1 FROM dav_accounts AS a WHERE a.id = NEW.account
             AND COALESCE(json_extract(a.json, '$.google'), 0) = 0
             AND COALESCE(json_extract(a.json, '$.microsoft'), 0) = 0))) OR OLD.id IS NOT NEW.id);
                 INSERT INTO sync_changes (source, row_key, deleted) SELECT 'dav_calendars', NEW.id, 0
                 WHERE ((1) AND (EXISTS (SELECT 1 FROM dav_accounts AS a WHERE a.id = NEW.account
             AND COALESCE(json_extract(a.json, '$.google'), 0) = 0
             AND COALESCE(json_extract(a.json, '$.microsoft'), 0) = 0))) AND (NOT ((1) AND (EXISTS (SELECT 1 FROM dav_accounts AS a WHERE a.id = OLD.account
             AND COALESCE(json_extract(a.json, '$.google'), 0) = 0
             AND COALESCE(json_extract(a.json, '$.microsoft'), 0) = 0))) OR OLD.id IS NOT NEW.id OR OLD.account IS NOT NEW.account
                     OR OLD.url IS NOT NEW.url
                     OR OLD.enabled IS NOT NEW.enabled
                     OR json_extract(CASE WHEN json_valid(OLD.json) THEN OLD.json END, '$.tasks_enabled') IS NOT json_extract(CASE WHEN json_valid(NEW.json) THEN NEW.json END, '$.tasks_enabled')
                     OR json_extract(CASE WHEN json_valid(OLD.json) THEN OLD.json END, '$.local_color') IS NOT json_extract(CASE WHEN json_valid(NEW.json) THEN NEW.json END, '$.local_color'));
             END;
