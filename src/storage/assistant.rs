use super::{Store, sealed};
use crate::{
    llm::{Analysis, Settings},
    report::Report,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Serialize)]
pub(crate) struct Profile {
    pub name: String,
    pub settings: Settings,
    pub has_key: bool,
    pub is_default: bool,
}

impl Store {
    pub(crate) async fn save_import(
        &self,
        user: &str,
        project: &str,
        report: Report,
    ) -> Result<i64> {
        self.owner(user, project).await?;
        let (data, digest) = tokio::task::spawn_blocking(move || {
            let data = serde_json::to_string(&report)?;
            let digest = hex::encode(Sha256::digest(data.as_bytes()));
            Ok::<_, anyhow::Error>((data, digest))
        })
        .await??;
        if let Some(id) =
            sqlx::query_scalar("SELECT id FROM imported_reports WHERE project = ? AND digest = ?")
                .bind(project)
                .bind(&digest)
                .fetch_optional(&self.0)
                .await?
        {
            return Ok(id);
        }
        let key = self.1.clone();
        let field = format!("{project}:{digest}");
        let encrypted =
            tokio::task::spawn_blocking(move || sealed::seal(&key, "report.import", &field, &data))
                .await??;
        Ok(sqlx::query_scalar(
            "INSERT INTO imported_reports(project,digest,data) VALUES (?,?,?)
                ON CONFLICT(project,digest) DO UPDATE SET digest = excluded.digest RETURNING id",
        )
        .bind(project)
        .bind(digest)
        .bind(encrypted)
        .fetch_one(&self.0)
        .await?)
    }

    pub(crate) async fn imports(&self, user: &str, project: &str) -> Result<Vec<(i64, i64)>> {
        self.access(user, project).await?;
        Ok(sqlx::query_as(
            "SELECT id, recorded_at FROM imported_reports WHERE project = ? ORDER BY id DESC LIMIT 1",
        )
        .bind(project)
        .fetch_all(&self.0)
        .await?)
    }

    pub(crate) async fn imported(&self, user: &str, project: &str, id: i64) -> Result<Report> {
        self.access(user, project).await?;
        let (digest, data): (String, String) = sqlx::query_as(
            "SELECT digest, data FROM imported_reports WHERE project = ? AND id = ?",
        )
        .bind(project)
        .bind(id)
        .fetch_one(&self.0)
        .await?;
        let key = self.1.clone();
        let field = format!("{project}:{digest}");
        tokio::task::spawn_blocking(move || {
            let plain = sealed::open(&key, "report.import", &field, &data)?;
            Ok(serde_json::from_str(&plain)?)
        })
        .await?
    }

    async fn legacy_connection(&self, user: &str) -> Result<Option<(Settings, Option<String>)>> {
        let row: Option<(String, Option<String>)> =
            sqlx::query_as("SELECT settings, secret FROM assistant_connections WHERE user = ?")
                .bind(user)
                .fetch_optional(&self.0)
                .await?;
        if let Some((settings, secret)) = row {
            let key = secret
                .map(|value| sealed::open(&self.1, "assistant.key", user, &value))
                .transpose()?;
            return Ok(Some((serde_json::from_str(&settings)?, key)));
        }
        let legacy: Option<(String, String)> = sqlx::query_as(
            "SELECT provider, model FROM ai_connections WHERE user = ? AND active = 1",
        )
        .bind(user)
        .fetch_optional(&self.0)
        .await?;
        if let Some((provider, model)) = legacy {
            let provider = provider.parse()?;
            let settings = Settings::defaults(provider, model);
            return Ok(Some((settings, self.connection_key(user, provider).await?)));
        }
        Ok(None)
    }

    pub(crate) async fn migrate_profiles(&self, user: &str) -> Result<()> {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM provider_defaults WHERE user = ?)")
                .bind(user)
                .fetch_one(&self.0)
                .await?;
        if exists {
            return Ok(());
        }
        let legacy = self.legacy_connection(user).await?;
        let previous: Vec<(String, String)> = sqlx::query_as(
            "SELECT provider, COALESCE(model, '') FROM ai_connections WHERE user = ?",
        )
        .bind(user)
        .fetch_all(&self.0)
        .await?;
        let mut profiles = Vec::new();
        for (provider, model) in previous {
            let provider = provider.parse()?;
            let settings = Settings::defaults(provider, model);
            profiles.push((
                settings.provider.id(),
                serde_json::to_string(&settings)?,
                self.profile_secret(
                    user,
                    settings.provider.id(),
                    self.connection_key(user, provider).await?.as_deref(),
                )?,
            ));
        }
        let preferred = if let Some((settings, secret)) = legacy {
            profiles.push((
                "default",
                serde_json::to_string(&settings)?,
                self.profile_secret(user, "default", secret.as_deref())?,
            ));
            Some("default")
        } else {
            None
        };
        let mut tx = self.0.begin().await?;
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM provider_defaults WHERE user = ?)")
                .bind(user)
                .fetch_one(&mut *tx)
                .await?;
        if !exists {
            for (name, settings, secret) in profiles {
                sqlx::query("INSERT INTO provider_profiles(user, name, settings, secret) VALUES (?, ?, ?, ?)")
                    .bind(user).bind(name).bind(settings).bind(secret).execute(&mut *tx).await?;
            }
            sqlx::query("INSERT INTO provider_defaults(user, name) VALUES (?, ?)")
                .bind(user)
                .bind(preferred)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    fn profile_secret(&self, user: &str, name: &str, key: Option<&str>) -> Result<Option<String>> {
        key.map(|key| sealed::seal(&self.1, "provider.key", &format!("{user}:{name}"), key))
            .transpose()
    }

    pub(crate) async fn profiles(&self, user: &str) -> Result<Vec<Profile>> {
        self.migrate_profiles(user).await?;
        let rows: Vec<(String, String, bool, bool)> = sqlx::query_as(
            "SELECT p.name, p.settings, p.secret IS NOT NULL, COALESCE(p.name = d.name, 0)
             FROM provider_profiles p JOIN provider_defaults d ON d.user = p.user
             WHERE p.user = ? ORDER BY p.name",
        )
        .bind(user)
        .fetch_all(&self.0)
        .await?;
        rows.into_iter()
            .map(|(name, data, has_key, is_default)| {
                Ok(Profile {
                    name,
                    settings: serde_json::from_str(&data)?,
                    has_key,
                    is_default,
                })
            })
            .collect()
    }

    pub(crate) async fn connection(
        &self,
        user: &str,
        name: Option<&str>,
    ) -> Result<Option<(Settings, Option<String>)>> {
        self.migrate_profiles(user).await?;
        let row: Option<(String, String, Option<String>)> = sqlx::query_as(
            "SELECT p.name, p.settings, p.secret FROM provider_profiles p JOIN provider_defaults d
             ON d.user = p.user WHERE p.user = ? AND p.name = COALESCE(?, d.name)",
        )
        .bind(user)
        .bind(name)
        .fetch_optional(&self.0)
        .await?;
        row.map(|(name, data, secret)| {
            let key = secret
                .map(|value| {
                    sealed::open(&self.1, "provider.key", &format!("{user}:{name}"), &value)
                })
                .transpose()?;
            Ok((serde_json::from_str(&data)?, key))
        })
        .transpose()
    }

    pub(crate) async fn save_profile(
        &self,
        user: &str,
        name: &str,
        settings: &Settings,
        key: Option<&str>,
        edit: bool,
    ) -> Result<()> {
        self.migrate_profiles(user).await?;
        ensure!(crate::auth::label(name), "Invalid profile name");
        settings.validate()?;
        ensure!(
            !settings.provider.requires_key() || key.is_some(),
            "This provider requires an API key"
        );
        ensure!(
            key.is_none_or(|key| !key.is_empty()
                && key.len() <= 4096
                && key.bytes().all(|byte| byte.is_ascii_graphic())
                && !settings.model.contains(key)
                && !settings.endpoint.contains(key)
                && !name.contains(key)),
            "Invalid API key or API key used outside the credential field"
        );
        let secret = self.profile_secret(user, name, key)?;
        let settings = serde_json::to_string(settings)?;
        let mut tx = self.0.begin().await?;
        if edit {
            let result = sqlx::query(
                "UPDATE provider_profiles SET settings = ?, secret = ? WHERE user = ? AND name = ?",
            )
            .bind(settings)
            .bind(secret)
            .bind(user)
            .bind(name)
            .execute(&mut *tx)
            .await?;
            ensure!(result.rows_affected() == 1, "Profile not found");
        } else {
            let result = sqlx::query("INSERT INTO provider_profiles(user, name, settings, secret) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING")
                .bind(user).bind(name).bind(settings).bind(secret).execute(&mut *tx).await?;
            ensure!(result.rows_affected() == 1, "Profile name already exists");
        }
        sqlx::query("UPDATE provider_defaults SET name = ? WHERE user = ? AND name IS NULL")
            .bind(name)
            .bind(user)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn use_profile(&self, user: &str, name: &str) -> Result<()> {
        self.migrate_profiles(user).await?;
        let result = sqlx::query(
            "UPDATE provider_defaults SET name = ? WHERE user = ?
            AND EXISTS(SELECT 1 FROM provider_profiles WHERE user = ? AND name = ?)",
        )
        .bind(name)
        .bind(user)
        .bind(user)
        .bind(name)
        .execute(&self.0)
        .await?;
        ensure!(result.rows_affected() == 1, "Profile not found");
        Ok(())
    }

    pub(crate) async fn remove_profile(&self, user: &str, name: &str) -> Result<()> {
        self.migrate_profiles(user).await?;
        let mut tx = self.0.begin().await?;
        sqlx::query("UPDATE provider_defaults SET name = NULL WHERE user = ? AND name = ?")
            .bind(user)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        let result = sqlx::query("DELETE FROM provider_profiles WHERE user = ? AND name = ?")
            .bind(user)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        ensure!(result.rows_affected() == 1, "Profile not found");
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn configured(
        &self,
        user: &str,
        profile: Option<&str>,
        model: Option<&str>,
    ) -> Result<(Settings, Option<String>)> {
        let (mut settings, key) = self.connection(user, profile).await?
            .context("Profile not found or no default selected. Use rustscope --connect or provider use PROFILE")?;
        if let Some(model) = model {
            ensure!(
                key.as_ref().is_none_or(|key| !model.contains(key)),
                "Invalid model ID"
            );
            settings.model = model.to_owned();
        }
        settings.validate()?;
        Ok((settings, key))
    }

    pub(crate) async fn analysis(
        &self,
        user: &str,
        project: &str,
        report: &str,
    ) -> Result<Option<Analysis>> {
        self.access(user, project).await?;
        let data: Option<String> = sqlx::query_scalar(
            "SELECT data FROM assistant_guidance WHERE project = ? AND report = ?",
        )
        .bind(project)
        .bind(report)
        .fetch_optional(&self.0)
        .await?;
        data.map(|value| Ok(serde_json::from_str(&value)?))
            .transpose()
    }

    pub(crate) async fn recent_analysis(&self, user: &str) -> Result<Vec<(String, String, i64)>> {
        Ok(sqlx::query_as(
            "SELECT a.project, a.report, json_extract(a.data, '$.generated_at')
            FROM assistant_guidance a JOIN members m ON a.project = m.project
            WHERE m.user = ? AND (a.report NOT LIKE 'h:%' OR m.role = 'owner')
            ORDER BY 3 DESC LIMIT 8",
        )
        .bind(user)
        .fetch_all(&self.0)
        .await?)
    }

    pub(crate) async fn cached_analysis(
        &self,
        user: &str,
        project: &str,
        report: &str,
        fingerprint: &str,
    ) -> Result<Option<Analysis>> {
        let data: Option<String> = sqlx::query_scalar(
            "SELECT a.data FROM analysis_cache a JOIN members m ON m.project=a.project AND m.user=a.user
             WHERE a.user=? AND a.project=? AND a.report=? AND a.fingerprint=? AND m.role='owner'",
        ).bind(user).bind(project).bind(report).bind(fingerprint).fetch_optional(&self.0).await?;
        data.map(|value| Ok(serde_json::from_str(&value)?))
            .transpose()
    }

    pub(crate) async fn save_analysis(
        &self,
        user: &str,
        project: &str,
        report: &str,
        fingerprint: &str,
        analysis: &Analysis,
    ) -> Result<()> {
        self.owner(user, project).await?;
        let data = serde_json::to_string(analysis)?;
        let mut tx = self.0.begin().await?;
        sqlx::query("INSERT OR REPLACE INTO analysis_cache(user,project,report,fingerprint,data) VALUES (?,?,?,?,?)")
            .bind(user).bind(project).bind(report).bind(fingerprint).bind(&data).execute(&mut *tx).await?;
        sqlx::query(
            "DELETE FROM analysis_cache WHERE rowid IN (
            SELECT rowid FROM analysis_cache WHERE user=? AND project=? AND report=?
            ORDER BY rowid DESC LIMIT -1 OFFSET 8)",
        )
        .bind(user)
        .bind(project)
        .bind(report)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO assistant_guidance(project, report, data) VALUES (?, ?, ?)
             ON CONFLICT(project, report) DO UPDATE SET data = excluded.data",
        )
        .bind(project)
        .bind(report)
        .bind(data)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::llm::Provider;
    use crate::model::{Policy, Project, Scan};

    #[tokio::test]
    async fn migrated_provider_key_and_settings_remain_scoped() -> Result<()> {
        let dir = std::env::temp_dir().join(crate::auth::token());
        std::fs::create_dir(&dir)?;
        let path = dir.join("rustscope.sqlite");
        let store = Store::open(&path).await?;
        let project = Project {
            id: "archived-project".into(),
            name: "Archived project".into(),
            base: "https://example.invalid/".into(),
            expires: 1,
            challenge: String::new(),
            verified: true,
            demo: false,
            upgrade: false,
        };
        store.create("owner", &project).await?;
        store
            .member("owner", &project.id, "viewer", "viewer")
            .await?;
        let target = "https://example.invalid/historical";
        let scan = Scan {
            id: "legacy-scan".into(),
            project: project.id.clone(),
            target: sealed::seal(&store.1, "scan.target", "legacy-scan", target)?,
            release: "v1".into(),
            environment: "test".into(),
            policy: Policy {
                download: false,
                hsts_min: None,
                sri: false,
                expected_form: None,
            },
            version: "1".into(),
            at: 10,
            observed_at: 11,
            status: "running".into(),
            results: Vec::new(),
        };
        sqlx::query(
            "INSERT INTO scans(id, project, requester, request_id, fixture, status, data)
            VALUES (?, ?, 'owner', 'request', '', 'complete', ?)",
        )
        .bind(&scan.id)
        .bind(&project.id)
        .bind(serde_json::to_string(&scan)?)
        .execute(&store.0)
        .await?;
        let ciphertext = sealed::seal(&store.1, "ai.key", "owner:openai", "legacy-example-key")?;
        sqlx::query(
            "INSERT INTO ai_connections(user, provider, secret, model, active)
             VALUES ('owner', 'openai', ?, 'old-model', 1)",
        )
        .bind(ciphertext)
        .execute(&store.0)
        .await?;
        sqlx::query("DROP TABLE assistant_connections")
            .execute(&store.0)
            .await?;
        store.0.close().await;

        let store = Store::open(&path).await?;
        let archived = store.scans("viewer", &project.id).await?;
        assert_eq!(archived[0].target, target);
        assert_eq!(archived[0].status, "complete");
        assert!(store.scans("other", &project.id).await.is_err());
        let (settings, secret) = store.connection("owner", None).await?.unwrap();
        assert_eq!(settings.provider, Provider::OpenAi);
        assert_eq!(settings.model, "old-model");
        assert_eq!(secret.as_deref(), Some("legacy-example-key"));
        assert!(store.connection("other", None).await?.is_none());
        store
            .save_profile(
                "owner",
                "local",
                &Settings::defaults(Provider::Ollama, "new-model".into()),
                None,
                false,
            )
            .await?;
        store.use_profile("owner", "local").await?;
        assert_eq!(store.profiles("owner").await?.len(), 3);
        let (settings, secret) = store.connection("owner", None).await?.unwrap();
        assert_eq!(settings.model, "new-model");
        assert!(secret.is_none());
        store.remove_profile("owner", "local").await?;
        assert!(store.connection("owner", None).await?.is_none());

        let mut current = Settings::defaults(Provider::Compatible, "preserved".into());
        current.endpoint = "https://example.invalid/providers/v1".into();
        current.timeout_seconds = 93;
        current.max_output_tokens = 825;
        let secret = sealed::seal(&store.1, "assistant.key", "current", "existing-key")?;
        sqlx::query("INSERT INTO assistant_connections(user, settings, secret) VALUES (?, ?, ?)")
            .bind("current")
            .bind(serde_json::to_string(&current)?)
            .bind(secret)
            .execute(&store.0)
            .await?;
        let (settings, secret) = store.connection("current", None).await?.unwrap();
        assert_eq!(
            serde_json::to_value(&settings)?,
            serde_json::to_value(&current)?
        );
        assert_eq!(secret.as_deref(), Some("existing-key"));
        assert!(store.profiles("current").await?[0].is_default);
        store.0.close().await;
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }
}
