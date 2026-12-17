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
        sqlx::raw_sql(include_str!("../migrations/0007_provider_profiles.sql"))
            .execute(&mut *tx)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0008_performance.sql"))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Self(pool, Arc::new(key)))
    }

    pub(crate) async fn report_count(&self, user: &str) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT COALESCE(SUM(
                (SELECT COUNT(*) FROM imported_reports i WHERE i.project = m.project) +
                (SELECT COUNT(*) FROM scans s WHERE s.project = m.project) +
                CASE WHEN m.role = 'owner' THEN
                    (SELECT COUNT(*) FROM header_reviews h WHERE h.project = m.project)
                    ELSE 0 END), 0) FROM members m WHERE m.user = ?",
        )
        .bind(user)
        .fetch_one(&self.0)
        .await?)
    }

    pub(crate) async fn history_rows(
        &self,
        user: &str,
        project: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<(i64, String)>> {
        let role: String =
            sqlx::query_scalar("SELECT role FROM members WHERE user = ? AND project = ?")
                .bind(user)
                .bind(project)
                .fetch_one(&self.0)
                .await?;
        // Each branch needs only enough rows to fill the requested window.
        Ok(sqlx::query_as(
            "WITH imported AS (
                SELECT recorded_at AS at, id, 'i:' || id || char(9) || 'Imported report' AS row
                FROM imported_reports WHERE project = ?1 ORDER BY recorded_at DESC, id DESC LIMIT ?3
            ), archived AS (
                SELECT COALESCE(json_extract(data,'$.at'),0) AS at, id,
                    's:' || id || char(9) || 'Assessment archive' || char(9) || status AS row
                FROM scans WHERE project = ?1 ORDER BY json_extract(data,'$.at') DESC, id DESC LIMIT ?3
            ), headers AS (
                SELECT assessed_at AS at, id, 'h:' || id || char(9) ||
                    CASE WHEN json_extract(data,'$.har.browser') THEN 'Browser Capture archive'
                         WHEN json_extract(data,'$.har') IS NOT NULL THEN 'HAR archive'
                         ELSE 'Header Review' END || char(9) || 'HTTP ' || json_extract(data,'$.status') AS row
                FROM header_reviews WHERE project = ?1 AND ?2 = 'owner'
                ORDER BY assessed_at DESC, id DESC LIMIT ?3
            ) SELECT at, row FROM (
                SELECT at,row,id,0 AS kind FROM imported
                UNION ALL SELECT at,row,id,1 FROM archived
                UNION ALL SELECT at,row,id,2 FROM headers
            ) ORDER BY at DESC, kind, id DESC LIMIT ?4 OFFSET ?5",
        ).bind(project).bind(role).bind(if limit < 0 { -1 } else { limit + offset })
            .bind(limit).bind(offset).fetch_all(&self.0).await?)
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

    pub(crate) async fn members(&self, user: &str, project: &str) -> Result<Vec<(String, String)>> {
        self.access(user, project).await?;
        Ok(
            sqlx::query_as("SELECT user, role FROM members WHERE project = ? ORDER BY user")
                .bind(project)
                .fetch_all(&self.0)
                .await?,
        )
    }

    pub(crate) async fn remove_member(
        &self,
        user: &str,
        project: &str,
        member: &str,
    ) -> Result<()> {
        self.owner(user, project).await?;
        let changed =
            sqlx::query("DELETE FROM members WHERE project = ? AND user = ? AND role <> 'owner'")
                .bind(project)
                .bind(member)
                .execute(&self.0)
                .await?;
        ensure!(
            changed.rows_affected() == 1,
            "Member not found or is the owner"
        );
        Ok(())
    }

    pub(crate) async fn rename_project(&self, user: &str, project: &str, name: &str) -> Result<()> {
        self.owner(user, project).await?;
        ensure!(
            !name.trim().is_empty() && name.len() <= 160,
            "Project name must contain 1–160 bytes"
        );
        sqlx::query("UPDATE projects SET data = json_set(data, '$.name', ?) WHERE id = ?")
            .bind(name.trim())
            .bind(project)
            .execute(&self.0)
            .await?;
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
