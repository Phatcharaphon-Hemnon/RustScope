CREATE TABLE IF NOT EXISTS browser_saves (
    capture TEXT PRIMARY KEY,
    project TEXT NOT NULL REFERENCES projects(id),
    review INTEGER NOT NULL UNIQUE REFERENCES header_reviews(id) ON DELETE CASCADE
);
