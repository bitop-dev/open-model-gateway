//! The Files API's visibility lookups: one file, or every file of a list,
//! each by one query whatever the ids name.
use uuid::Uuid;

use super::{FileError, FileStorage, Row, StoredFile, expiry_sql, row_columns};
use crate::visibility::{Viewer, visible_sql};

/// Live files of workspace `$2` that viewer `$3` may see, among the ids the
/// statement's `id_predicate` admits.
fn visible_query(id_predicate: &str) -> String {
    format!(
        "SELECT {cols} FROM stored_files f CROSS JOIN installation_settings s WHERE s.singleton AND {id_predicate} AND f.workspace_id=$2 AND f.deleted_at IS NULL AND f.committed_at IS NOT NULL AND coalesce({expiry},'infinity')>now() AND {visible}",
        cols = row_columns(),
        expiry = expiry_sql(),
        visible = visible_sql("$2", "$3", "f.created_by_user_id"),
    )
}

impl FileStorage {
    /// A live file of workspace `workspace_id` that `viewer` may see
    /// (`crate::visibility`): `None` for a hidden file exactly as for a
    /// missing one, from the same single query.
    pub async fn get_visible(
        &self,
        id: Uuid,
        workspace_id: Uuid,
        viewer: Viewer,
    ) -> Result<Option<StoredFile>, FileError> {
        let row: Option<Row> = sqlx::query_as(&visible_query("f.id=$1"))
            .bind(id)
            .bind(workspace_id)
            .bind(viewer.user())
            .fetch_optional(&self.db.pool)
            .await?;
        row.map(Row::into_file).transpose()
    }

    /// The live files among `ids` of workspace `workspace_id` that `viewer`
    /// may see, in one query: a hidden file is left out exactly as a
    /// missing one is. Order is not kept; callers match by id.
    pub async fn get_visible_all(
        &self,
        ids: &[Uuid],
        workspace_id: Uuid,
        viewer: Viewer,
    ) -> Result<Vec<StoredFile>, FileError> {
        let rows: Vec<Row> = sqlx::query_as(&visible_query("f.id = ANY($1)"))
            .bind(ids)
            .bind(workspace_id)
            .bind(viewer.user())
            .fetch_all(&self.db.pool)
            .await?;
        rows.into_iter().map(Row::into_file).collect()
    }
}
