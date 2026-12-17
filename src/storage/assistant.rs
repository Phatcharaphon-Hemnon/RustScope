use super::{Store, sealed};
use crate::{
    llm::{Analysis, Settings},
    report::Report,
};
use anyhow::Result;
use sha2::{Digest, Sha256};

impl Store {
    pub(crate) async fn save_import(
        &self,
        user: &str,
        project: &str,
        report: &Report,
    ) -> Result<i64> {
        self.owner(user, project).await?;
        let data = serde_json::to_string(report)?;
        let digest = hex::encode(Sha256::digest(data.as_bytes()));
        let encrypted = sealed::seal(
            &self.1,
            "report.import",
            &format!("{project}:{digest}"),
            &data,
        )?;
        Ok(sqlx::query_scalar(
            "INSERT INTO imported_reports(project, digest, data) VALUES (?, ?, ?)
             ON CONFLICT(project, digest) DO UPDATE SET digest = excluded.digest RETURNING id",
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
            "SELECT id, recorded_at FROM imported_reports WHERE project = ? ORDER BY id DESC",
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
        Ok(serde_json::from_str(&sealed::open(
            &self.1,
            "report.import",
            &format!("{project}:{digest}"),
            &data,
        )?)?)
    }

    pub(crate) async fn connection(
        &self,
        user: &str,
    ) -> Result<Option<(Settings, Option<String>)>> {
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

    pub(crate) async fn save_connection(
        &self,
        user: &str,
        settings: &Settings,
        key: Option<&str>,
    ) -> Result<()> {
        let secret = key
            .map(|value| sealed::seal(&self.1, "assistant.key", user, value))
            .transpose()?;
        sqlx::query(
            "INSERT INTO assistant_connections(user, settings, secret) VALUES (?, ?, ?)
             ON CONFLICT(user) DO UPDATE SET settings = excluded.settings, secret = excluded.secret",
        ).bind(user).bind(serde_json::to_string(settings)?).bind(secret).execute(&self.0).await?;
        Ok(())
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

    pub(crate) async fn save_analysis(
        &self,
        user: &str,
        project: &str,
        report: &str,
        analysis: &Analysis,
    ) -> Result<()> {
        self.owner(user, project).await?;
        sqlx::query(
            "INSERT INTO assistant_guidance(project, report, data) VALUES (?, ?, ?)
             ON CONFLICT(project, report) DO UPDATE SET data = excluded.data",
        )
        .bind(project)
        .bind(report)
        .bind(serde_json::to_string(analysis)?)
        .execute(&self.0)
        .await?;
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
        let (settings, secret) = store.connection("owner").await?.unwrap();
        assert_eq!(settings.provider, Provider::OpenAi);
        assert_eq!(settings.model, "old-model");
        assert_eq!(secret.as_deref(), Some("legacy-example-key"));
        assert!(store.connection("other").await?.is_none());
        store
            .save_connection(
                "owner",
                &Settings::defaults(Provider::Ollama, "new-model".into()),
                None,
            )
            .await?;
        let (settings, secret) = store.connection("owner").await?.unwrap();
        assert_eq!(settings.model, "new-model");
        assert!(secret.is_none());
        store.0.close().await;
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }
}
