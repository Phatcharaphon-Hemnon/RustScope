use super::{Store, sealed};
use crate::llm::{LegacyGuidance, Provider};
use anyhow::Result;
use sqlx::SqliteConnection;

impl Store {
    pub(crate) async fn connection_key(
        &self,
        user: &str,
        provider: Provider,
    ) -> Result<Option<String>> {
        let mut connection = self.0.acquire().await?;
        self.read_connection_key(&mut connection, user, provider)
            .await
    }

    async fn read_connection_key(
        &self,
        connection: &mut SqliteConnection,
        user: &str,
        provider: Provider,
    ) -> Result<Option<String>> {
        let secret: Option<String> =
            sqlx::query_scalar("SELECT secret FROM ai_connections WHERE user = ? AND provider = ?")
                .bind(user)
                .bind(provider.id())
                .fetch_optional(connection)
                .await?
                .flatten();
        secret
            .map(|value| {
                sealed::open(
                    &self.1,
                    "ai.key",
                    &format!("{user}:{}", provider.id()),
                    &value,
                )
            })
            .transpose()
    }

    pub(crate) async fn guidance(
        &self,
        user: &str,
        project: &str,
        review: i64,
    ) -> Result<Option<LegacyGuidance>> {
        let data: Option<String> = sqlx::query_scalar(
            "SELECT a.data FROM ai_guidance a JOIN header_reviews h ON h.id = a.review
             JOIN members m ON m.project = h.project
             WHERE h.id = ? AND h.project = ? AND m.user = ? AND m.role = 'owner'",
        )
        .bind(review)
        .bind(project)
        .bind(user)
        .fetch_optional(&self.0)
        .await?;
        data.map(|value| Ok(serde_json::from_str(&value)?))
            .transpose()
    }
}
