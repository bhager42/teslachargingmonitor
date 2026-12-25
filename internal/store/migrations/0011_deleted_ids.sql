-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Copyright (C) 2026 Brad Hager and contributors

-- The highest deleted device and gateway ids. SQLite would give the id of a
-- deleted row to the next one, which would then inherit whatever a running
-- tcmon still holds for the old id (alert states, polls in flight).
CREATE TABLE deleted_ids (
    kind    TEXT    PRIMARY KEY CHECK (kind IN ('device', 'gateway')),
    last_id INTEGER NOT NULL
);

CREATE TRIGGER devices_remember_id AFTER DELETE ON devices BEGIN
    INSERT INTO deleted_ids (kind, last_id) VALUES ('device', OLD.id)
        ON CONFLICT (kind) DO UPDATE SET last_id = MAX(last_id, excluded.last_id);
END;

CREATE TRIGGER gateways_remember_id AFTER DELETE ON gateways BEGIN
    INSERT INTO deleted_ids (kind, last_id) VALUES ('gateway', OLD.id)
        ON CONFLICT (kind) DO UPDATE SET last_id = MAX(last_id, excluded.last_id);
END;
