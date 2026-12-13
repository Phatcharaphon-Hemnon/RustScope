CREATE TABLE IF NOT EXISTS har_entries (
    review INTEGER NOT NULL REFERENCES header_reviews(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (review, position)
);
