//! Durable key-value store for the server's read-receipt and status-update
//! state (01 §4.6.1 rule 2: requests survive a restart). SQLite, one table;
//! the server keeps everything in memory too and writes changed entries
//! through, so reads never touch the disk.

use crate::{Code, Error, Result};
use rusqlite::Connection;
use std::path::Path;

/// `None`: memory only (tests that do not restart).
// shortcut: one JSON value per user (all their requests) or thread, rewritten
// on every change; fine for a reference, a busy server wants a row per request.
pub struct Store(Option<Connection>);

fn err(e: rusqlite::Error) -> Error {
    // Storage failures are temporary for the peer: 503, retry.
    Error::new(Code::Http, format!("store: {e}"))
}

impl Store {
    pub fn memory() -> Store {
        Store(None)
    }

    pub fn open(path: &Path) -> Result<Store> {
        let c = Connection::open(path).map_err(err)?;
        c.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL) STRICT;",
        )
        .map_err(err)?;
        Ok(Store(Some(c)))
    }

    /// Every entry, for loading at start.
    pub fn all(&self) -> Result<Vec<(String, String)>> {
        let Some(c) = &self.0 else {
            return Ok(vec![]);
        };
        let mut q = c.prepare("SELECT k, v FROM kv").map_err(err)?;
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(err)?
            .collect::<rusqlite::Result<_>>()
            .map_err(err)
    }

    /// Writes (`Some`) or deletes (`None`) entries in one transaction.
    pub fn write(&mut self, changes: Vec<(String, Option<String>)>) -> Result<()> {
        let Some(c) = &mut self.0 else {
            return Ok(());
        };
        let tx = c.transaction().map_err(err)?;
        for (k, v) in changes {
            match v {
                Some(v) => tx.execute("INSERT OR REPLACE INTO kv (k, v) VALUES (?1, ?2)", (k, v)),
                None => tx.execute("DELETE FROM kv WHERE k = ?1", [k]),
            }
            .map_err(err)?;
        }
        tx.commit().map_err(err)
    }
}
