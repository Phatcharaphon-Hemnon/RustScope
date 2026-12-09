CREATE TABLE IF NOT EXISTS header_reviews (
    id INTEGER PRIMARY KEY,
    project TEXT NOT NULL REFERENCES projects(id),
    assessed_at INTEGER NOT NULL,
    data TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS header_reviews_by_project
    ON header_reviews(project, assessed_at DESC, id DESC);
