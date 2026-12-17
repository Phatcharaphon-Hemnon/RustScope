mod ai;
mod assistant;
mod sealed;

use crate::model::{HarEntry, HeaderReview, Project, Review, Scan};
use anyhow::{Result, anyhow, ensure};
use ring::aead::LessSafeKey;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{SqliteConnection, SqlitePool};
use std::{path::Path, sync::Arc};

#[derive(Clone)]
pub struct Store(SqlitePool, Arc<LessSafeKey>);

impl Store {
    pub async fn open(path: &Path) -> Result<Self> {
        let key = sealed::key(path)?;
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;
        let mut tx = pool.begin().await?;
        sqlx::raw_sql(include_str!("../migrations/0001_storage.sql"))
            .execute(&mut *tx)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0002_header_reviews.sql"))
            .execute(&mut *tx)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0003_har_entries.sql"))
            .execute(&mut *tx)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0004_browser_saves.sql"))
            .execute(&mut *tx)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0005_ai.sql"))
            .execute(&mut *tx)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0006_assistant.sql"))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Self(pool, Arc::new(key)))
    }

    pub(crate) async fn projects_with_roles(
        &self,
        user: &str,
    ) -> Result<Vec<(String, String, String)>> {
        Ok(sqlx::query_as(
            "SELECT p.id, json_extract(p.data, '$.name'), m.role
             FROM projects p JOIN members m ON m.project = p.id
             WHERE m.user = ? ORDER BY p.rowid",
        )
        .bind(user)
        .fetch_all(&self.0)
        .await?)
    }

    pub async fn create(&self, user: &str, project: &Project) -> Result<()> {
        let mut stored = project.clone();
        stored.base = sealed::seal(&self.1, "project.base", &project.id, &project.base)?;
        let mut tx = self.0.begin().await?;
        sqlx::query("INSERT INTO projects (id, data) VALUES (?, ?)")
            .bind(&project.id)
            .bind(serde_json::to_string(&stored)?)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO members (project, user, role) VALUES (?, ?, 'owner')")
            .bind(&project.id)
            .bind(user)
            .execute(&mut *tx)
            .await?;
        audit(&mut tx, user, &project.id, "project_created", &project.id).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn access(&self, user: &str, id: &str) -> Result<(Project, String)> {
        self.project_access(&mut *self.0.acquire().await?, user, id)
            .await
    }

    pub(crate) async fn owner(&self, user: &str, id: &str) -> Result<Project> {
        let (project, role) = self.access(user, id).await?;
        ensure!(role == "owner", "This action requires the project owner");
        Ok(project)
    }

    pub async fn member(&self, user: &str, id: &str, other: &str, role: &str) -> Result<()> {
        ensure!(matches!(role, "reviewer" | "viewer"), "invalid member role");
        let mut tx = self.0.begin().await?;
        let (_, actor_role) = self.project_access(&mut tx, user, id).await?;
        ensure!(actor_role == "owner" && user != other, "forbidden");
        sqlx::query(
            "INSERT INTO members (project, user, role) VALUES (?, ?, ?)
             ON CONFLICT (project, user) DO UPDATE SET role = excluded.role
             WHERE members.role <> 'owner'",
        )
        .bind(id)
        .bind(other)
        .bind(role)
        .execute(&mut *tx)
        .await?;
        audit(&mut tx, user, id, role, other).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn scans(&self, user: &str, id: &str) -> Result<Vec<Scan>> {
        let mut tx = self.0.begin().await?;
        self.project_access(&mut tx, user, id).await?;
        let rows = sqlx::query_as::<_, (String, String, String)>(
            "SELECT id, data, status FROM scans WHERE project = ? ORDER BY rowid",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        rows.into_iter()
            .map(|(scan_id, data, status)| self.decode_scan(&scan_id, &data, status))
            .collect()
    }

    pub async fn har_entries(
        &self,
        review: i64,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<HarEntry>> {
        // The caller has already opened this owner-only report through header_review.
        let rows = sqlx::query_scalar::<_, String>(
            "SELECT data FROM har_entries WHERE review = ? AND position >= ? ORDER BY position LIMIT ?",
        )
        .bind(review)
        .bind(offset as i64)
        .bind(limit as i64)
        .fetch_all(&self.0)
        .await?;
        rows.into_iter()
            .map(|data| Ok(serde_json::from_str(&data)?))
            .collect()
    }

    pub async fn header_reviews(
        &self,
        user: &str,
        project: &str,
    ) -> Result<Vec<(i64, HeaderReview)>> {
        let mut tx = self.0.begin().await?;
        let (_, role) = self.project_access(&mut tx, user, project).await?;
        ensure!(role == "owner", "forbidden");
        let rows = sqlx::query_as::<_, (i64, String)>(
            "SELECT id, data FROM header_reviews WHERE project = ? ORDER BY assessed_at DESC, id DESC",
        )
        .bind(project)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        rows.into_iter()
            .map(|(id, data)| Ok((id, serde_json::from_str(&data)?)))
            .collect()
    }

    pub async fn header_review(&self, user: &str, project: &str, id: i64) -> Result<HeaderReview> {
        let mut tx = self.0.begin().await?;
        let (_, role) = self.project_access(&mut tx, user, project).await?;
        ensure!(role == "owner", "forbidden");
        let data = sqlx::query_scalar::<_, String>(
            "SELECT data FROM header_reviews WHERE project = ? AND id = ?",
        )
        .bind(project)
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(serde_json::from_str(&data)?)
    }

    pub async fn reviews(&self, user: &str, id: &str, scan: &str) -> Result<Vec<Review>> {
        let mut tx = self.0.begin().await?;
        self.project_access(&mut tx, user, id).await?;
        ensure!(scan_exists(&mut tx, id, scan).await?, "scan not found");
        let rows =
            sqlx::query_scalar::<_, String>("SELECT data FROM reviews WHERE scan = ? ORDER BY id")
                .bind(scan)
                .fetch_all(&mut *tx)
                .await?;
        audit(&mut tx, user, id, "report_read", scan).await?;
        tx.commit().await?;
        rows.into_iter()
            .map(|data| Ok(serde_json::from_str(&data)?))
            .collect()
    }

    async fn project_access(
        &self,
        conn: &mut SqliteConnection,
        user: &str,
        id: &str,
    ) -> Result<(Project, String)> {
        let (data, role) = sqlx::query_as::<_, (String, String)>(
            "SELECT p.data, m.role FROM projects p JOIN members m ON m.project = p.id
         WHERE p.id = ? AND m.user = ?",
        )
        .bind(id)
        .bind(user)
        .fetch_optional(conn)
        .await?
        .ok_or_else(|| anyhow!("project not found"))?;
        Ok((self.decode_project(id, &data)?, role))
    }

    fn decode_scan(&self, id: &str, data: &str, status: String) -> Result<Scan> {
        let mut scan: Scan = serde_json::from_str(data)?;
        scan.target = sealed::open(&self.1, "scan.target", id, &scan.target)?;
        scan.status = status;
        Ok(scan)
    }

    fn decode_project(&self, id: &str, data: &str) -> Result<Project> {
        let mut project: Project = serde_json::from_str(data)?;
        project.base = sealed::open(&self.1, "project.base", id, &project.base)?;
        Ok(project)
    }
}

async fn scan_exists(conn: &mut SqliteConnection, project: &str, scan: &str) -> Result<bool> {
    Ok(
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM scans WHERE id = ? AND project = ?)")
            .bind(scan)
            .bind(project)
            .fetch_one(conn)
            .await?,
    )
}

async fn audit(
    conn: &mut SqliteConnection,
    actor: &str,
    project: &str,
    action: &str,
    subject: &str,
) -> Result<()> {
    sqlx::query("INSERT INTO audit (project, actor, action, subject) VALUES (?, ?, ?, ?)")
        .bind(project)
        .bind(actor)
        .bind(action)
        .bind(subject)
        .execute(conn)
        .await?;
    Ok(())
}
