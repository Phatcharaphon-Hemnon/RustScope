CREATE TABLE IF NOT EXISTS provider_profiles (
    user TEXT NOT NULL,
    name TEXT NOT NULL,
    settings TEXT NOT NULL,
    secret TEXT,
    PRIMARY KEY (user, name)
);

CREATE TABLE IF NOT EXISTS provider_defaults (
    user TEXT PRIMARY KEY,
    name TEXT,
    FOREIGN KEY (user, name) REFERENCES provider_profiles(user, name)
);
