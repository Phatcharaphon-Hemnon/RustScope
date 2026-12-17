CREATE INDEX IF NOT EXISTS members_by_user ON members(user, project, role);
CREATE INDEX IF NOT EXISTS imported_reports_history ON imported_reports(project, recorded_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS scans_history ON scans(project, json_extract(data, '$.at') DESC, id DESC);
CREATE INDEX IF NOT EXISTS guidance_recent ON assistant_guidance(json_extract(data, '$.generated_at') DESC);

CREATE TABLE IF NOT EXISTS analysis_cache (
    user TEXT NOT NULL,
    project TEXT NOT NULL REFERENCES projects(id),
    report TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (user, project, report, fingerprint)
);
