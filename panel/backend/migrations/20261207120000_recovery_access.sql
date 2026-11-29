-- "Accès de récupération": the restricted account an external NAS uses to PULL
-- backups of the panel's own server over SSH/rsync (routes/recovery_access.rs).
--
-- One row (id = 1, the singleton pattern of 20260324000000): what the panel
-- wants. The agent owns the live state (files, account, password, journal);
-- the password itself is never stored anywhere.
--
-- `managed` turns true the first time the panel writes the files (apply or
-- adoption of the hand-made `nas-pull` setup) and stays true across a disable.
-- `paths` is a JSON array of {name, host_path}, the first one the working
-- directory. `enabled_at` is the reference of the staleness alert while no pull
-- has been seen yet.
CREATE TABLE IF NOT EXISTS recovery_access_settings (
    id                INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled           BOOLEAN NOT NULL DEFAULT FALSE,
    managed           BOOLEAN NOT NULL DEFAULT FALSE,
    username          VARCHAR(32) NOT NULL DEFAULT 'nas-pull',
    paths             TEXT NOT NULL DEFAULT '[]',
    allowed_ips       TEXT[] NOT NULL DEFAULT '{}',
    ssh_public_keys   TEXT[] NOT NULL DEFAULT '{}',
    alert_after_hours INTEGER CHECK (alert_after_hours IS NULL OR alert_after_hours BETWEEN 1 AND 8760),
    enabled_at        TIMESTAMPTZ,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO recovery_access_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;
