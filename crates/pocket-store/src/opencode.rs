//! The logins OpenCode 2 keeps on the host: the `credential` table of its own database.

use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, params};

use crate::Result;

#[derive(Clone, PartialEq, Eq)]
pub struct Credential {
    pub id: String,
    pub integration: String,
    pub label: String,
    /// JSON, with the secrets in it.
    pub value: String,
    pub connector: Option<String>,
    pub method: Option<String>,
    pub active: bool,
}

fn open(db: &Path, flags: OpenFlags, wait_s: u64) -> Result<Connection> {
    let c = Connection::open_with_flags(db, flags | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    c.busy_timeout(Duration::from_secs(wait_s))?;
    Ok(c)
}

/// Empty for a database without the table (an OpenCode from before it).
pub fn credentials(db: &Path) -> Result<Vec<Credential>> {
    let c = open(db, OpenFlags::SQLITE_OPEN_READ_ONLY, 5)?;
    let there: i64 = c.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'credential'",
        [],
        |r| r.get(0),
    )?;
    if there == 0 {
        return Ok(vec![]);
    }
    let mut q = c.prepare(
        "SELECT id, integration_id, label, value, connector_id, method_id, active FROM credential
         WHERE integration_id IS NOT NULL ORDER BY active DESC, time_created DESC, id DESC",
    )?;
    let rows = q.query_map([], |r| {
        Ok(Credential {
            id: r.get(0)?,
            integration: r.get(1)?,
            label: r.get(2)?,
            value: r.get(3)?,
            connector: r.get(4)?,
            method: r.get(5)?,
            active: r.get::<_, Option<bool>>(6)?.unwrap_or(false),
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Proves that a login could be written now, and changes nothing.
pub fn check_writable(db: &Path, id: &str) -> Result<bool> {
    let mut c = open(db, OpenFlags::SQLITE_OPEN_READ_WRITE, 5)?;
    let t = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let n = t.execute("UPDATE credential SET value = value WHERE id = ?1", [id])?;
    t.rollback()?;
    Ok(n == 1)
}

/// Replaces a login's value if it is still `old`; `false` when someone else changed it. Waits
/// only a second for other writers: the caller tries again.
pub fn replace_credential(db: &Path, id: &str, old: &str, new: &str, now_ms: u64) -> Result<bool> {
    let c = open(db, OpenFlags::SQLITE_OPEN_READ_WRITE, 1)?;
    let n = c.execute(
        "UPDATE credential SET value = ?3, time_updated = ?4 WHERE id = ?1 AND value = ?2",
        params![id, old, new, now_ms as i64],
    )?;
    Ok(n == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_replaces_only_what_it_read() {
        let db = std::env::temp_dir().join(format!("pocket-oc-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&db);
        let c = Connection::open(&db).unwrap();
        c.pragma_update(None, "journal_mode", "wal").unwrap();
        assert!(credentials(&db).unwrap().is_empty());
        c.execute_batch(
            "CREATE TABLE credential (id text PRIMARY KEY, integration_id text, label text NOT NULL,
                value text NOT NULL, connector_id text, method_id text, active integer,
                time_created integer NOT NULL, time_updated integer NOT NULL);
             INSERT INTO credential VALUES ('a','openai','default','{\"k\":1}',NULL,NULL,1,1,1),
                ('b','openai','work','{}',NULL,NULL,0,2,2), ('c',NULL,'x','{}',NULL,NULL,0,2,2);",
        )
        .unwrap();
        let all = credentials(&db).unwrap();
        let ids: Vec<_> = all.iter().map(|c| (c.id.as_str(), c.active)).collect();
        assert_eq!(ids, [("a", true), ("b", false)]);
        assert!(check_writable(&db, "a").unwrap() && !check_writable(&db, "x").unwrap());
        assert!(!replace_credential(&db, "a", "{}", "new", 5).unwrap());
        assert!(replace_credential(&db, "a", "{\"k\":1}", "new", 5).unwrap());
        assert_eq!(credentials(&db).unwrap()[0].value, "new");
        for x in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{x}", db.display()));
        }
    }
}
