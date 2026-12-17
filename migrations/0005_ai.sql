CREATE TABLE IF NOT EXISTS ai_connections (
    user TEXT NOT NULL,
    provider TEXT NOT NULL CHECK (provider IN ('openai', 'anthropic', 'gemini', 'ollama')),
    secret TEXT,
    model TEXT,
    active INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user, provider),
    CHECK (active = 0 OR model IS NOT NULL)
);

CREATE UNIQUE INDEX IF NOT EXISTS ai_one_active_provider
    ON ai_connections (user) WHERE active = 1;

CREATE TABLE IF NOT EXISTS ai_guidance (
    review INTEGER PRIMARY KEY REFERENCES header_reviews(id) ON DELETE CASCADE,
    data TEXT NOT NULL
);
