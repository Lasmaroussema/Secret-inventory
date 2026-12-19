//! SQLite storage: connection handling and schema migrations.

use std::path::{Path, PathBuf};

use rusqlite::Connection;

use crate::error::{Error, Result};

pub const DB_FILE: &str = "ssi.db";

/// Ordered schema migrations. Each runs once, inside a transaction, and the
/// `user_version` pragma records the applied version.
const MIGRATIONS: &[&str] = &[include_str!("../../migrations/001_init.sql")];

pub const SCHEMA_VERSION: i64 = MIGRATIONS.len() as i64;

pub struct Database {
    conn: Connection,
    path: PathBuf,
}

impl Database {
    /// Open an existing database. Fails when SSI has not been initialized.
    pub fn open(data_dir: &Path) -> Result<Self> {
        let path = data_dir.join(DB_FILE);
        if !path.is_file() {
            return Err(Error::NotInitialized(format!(
                "no database in {}",
                data_dir.display()
            )));
        }
        let conn = Connection::open(&path)?;
        let mut database = Database { conn, path };
        database.prepare()?;
        Ok(database)
    }

    /// Create the database if needed and bring the schema up to date.
    pub fn create(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let path = data_dir.join(DB_FILE);
        let existed = path.is_file();
        let conn = Connection::open(&path)?;
        let mut database = Database { conn, path };
        database.prepare()?;
        if !existed {
            restrict_permissions(&database.path);
        }
        Ok(database)
    }

    fn prepare(&mut self) -> Result<()> {
        self.conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        Self::migrate(&mut self.conn)?;
        Ok(())
    }

    fn migrate(conn: &mut Connection) -> Result<()> {
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        for (index, sql) in MIGRATIONS.iter().enumerate() {
            let target = index as i64 + 1;
            if version < target {
                let transaction = conn.transaction()?;
                transaction.execute_batch(sql)?;
                transaction.execute_batch(&format!("PRAGMA user_version = {target};"))?;
                transaction.commit()?;
            }
        }
        Ok(())
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn schema_version(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))?)
    }
}

/// The inventory holds sensitive metadata: restrict it to the owner where POSIX
/// permissions exist. On Windows the file inherits the user profile ACLs.
fn restrict_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    let _ = path;
}
