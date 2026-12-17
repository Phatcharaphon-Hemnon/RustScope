CREATE TABLE IF NOT EXISTS imported_reports (
    id INTEGER PRIMARY KEY,
    project TEXT NOT NULL REFERENCES projects(id),
    digest TEXT NOT NULL,
    recorded_at INTEGER NOT NULL DEFAULT (unixepoch()),
    data TEXT NOT NULL,
    UNIQUE (project, digest)
);

CREATE TABLE IF NOT EXISTS assistant_connections (
    user TEXT PRIMARY KEY,
    settings TEXT NOT NULL,
    secret TEXT
);

CREATE TABLE IF NOT EXISTS assistant_guidance (
    project TEXT NOT NULL REFERENCES projects(id),
    report TEXT NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (project, report)
);
