//! Host adapter for multiple local processes sharing a durable SQLite file.
//! Open a separate handle for every worker. Never put this on a network share.
use friendorfoe_facade::shared::{Plan, Refusal, Store};
use rusqlite::{params, Connection, OpenFlags, Transaction, TransactionBehavior};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use Refusal::*;

type Result<T> = std::result::Result<T, Refusal>;
fn unavailable(_: rusqlite::Error) -> Refusal {
    Unavailable
}

pub struct SqliteStore {
    path: PathBuf,
    generation: i64,
    lease_seconds: u32,
}
fn connect(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(unavailable)?;
    db.busy_timeout(Duration::from_secs(3))
        .map_err(unavailable)?;
    db.execute_batch("PRAGMA synchronous=FULL;")
        .map_err(unavailable)?;
    Ok(db)
}

impl SqliteStore {
    /// Provision once, separate from worker startup. A missing database
    /// during service must never be silently replaced with an empty one.
    pub fn initialize(path: &Path, policy: &str) -> Result<()> {
        if policy.is_empty() {
            return Err(Invalid);
        }
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .map_err(|_| Unavailable)?;
        let mut db = connect(path)?;
        let tx = db.transaction().map_err(unavailable)?;
        tx.execute_batch("
        CREATE TABLE active(policy TEXT NOT NULL, generation INTEGER NOT NULL);
        CREATE TABLE deliveries(id TEXT PRIMARY KEY, generation INTEGER NOT NULL, until INTEGER NOT NULL, pending INTEGER NOT NULL);
        CREATE TABLE charges(id TEXT NOT NULL, account TEXT NOT NULL, units INTEGER NOT NULL CHECK(units>=0), committed INTEGER, PRIMARY KEY(id,account));
        CREATE INDEX leases ON deliveries(pending,until);
        CREATE INDEX usage ON charges(account,committed);
        ").map_err(unavailable)?;
        tx.execute("INSERT INTO active VALUES(?,1)", [policy])
            .map_err(unavailable)?;
        tx.commit().map_err(unavailable)
    }
    pub fn open(path: &Path, policy: &str, lease_seconds: u32) -> Result<Self> {
        if !(1..=3600).contains(&lease_seconds) {
            return Err(Invalid);
        }
        let path = path.canonicalize().map_err(|_| Unavailable)?;
        let db = connect(&path)?;
        let (active, generation): (String, i64) = db
            .query_row("SELECT policy,generation FROM active", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(unavailable)?;
        if active != policy {
            return Err(Stale);
        }
        Ok(Self {
            path,
            generation,
            lease_seconds,
        })
    }
    /// Compare and swap. Reopen workers even if rolling back to an old digest.
    pub fn rotate(&self, next: &str) -> Result<()> {
        if next.is_empty() {
            return Err(Invalid);
        }
        let db = connect(&self.path)?;
        if db
            .execute(
                "UPDATE active SET policy=?, generation=generation+1 WHERE generation=?",
                params![next, self.generation],
            )
            .map_err(unavailable)?
            != 1
        {
            return Err(Stale);
        }
        Ok(())
    }
    fn transaction(
        &self,
        policy: &str,
        op: impl FnOnce(&Transaction<'_>, i64) -> Result<()>,
    ) -> Result<()> {
        let mut db = connect(&self.path)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(unavailable)?;
        let (active, generation, now): (String, i64, i64) = tx
            .query_row(
                "SELECT policy,generation,unixepoch() FROM active",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(unavailable)?;
        if generation != self.generation || active != policy {
            return Err(Stale);
        }
        tx.execute(
            "DELETE FROM charges WHERE committed IS NULL AND id IN
             (SELECT id FROM deliveries WHERE pending=1 AND (until<=? OR generation<>?))",
            params![now, generation],
        )
        .map_err(unavailable)?;
        tx.execute(
            "UPDATE deliveries SET pending=0 WHERE pending=1 AND (until<=? OR generation<>?)",
            params![now, generation],
        )
        .map_err(unavailable)?;
        op(&tx, now)?;
        tx.commit().map_err(unavailable)
    }

    fn finish(&self, policy: &str, id: &str, actual: Option<&Plan>) -> Result<()> {
        self.transaction(policy, |tx, now| {
            let changed = tx
                .execute(
                    "UPDATE deliveries SET pending=0
                 WHERE id=? AND generation=? AND pending=1 AND until>?",
                    params![id, self.generation, now],
                )
                .map_err(unavailable)?;
            if changed != 1 {
                return Err(Expired);
            }
            tx.execute("DELETE FROM charges WHERE id=? AND committed IS NULL", [id])
                .map_err(unavailable)?;
            if let Some(plan) = actual {
                apply(tx, id, plan, now, true)?;
            }
            Ok(())
        })
    }
}

fn apply(tx: &Transaction<'_>, id: &str, plan: &Plan, now: i64, settling: bool) -> Result<()> {
    if plan.expires_at.is_some_and(|end| end <= now as u64) {
        return Err(Expired);
    }
    for item in &plan.charges {
        if settling && item.attempt {
            continue;
        }
        let cutoff = if item.window_seconds == 0 {
            0
        } else {
            now.saturating_sub(i64::try_from(item.window_seconds).map_err(|_| Invalid)?)
        };
        // Timestamps have second precision. Include the boundary second
        // so rounding cannot release a rolling charge prematurely.
        let used: u64 = tx
            .query_row(
                "SELECT coalesce(sum(units),0) FROM charges
             WHERE account=? AND (committed IS NULL OR committed>=?)",
                params![item.account, cutoff],
                |r| r.get(0),
            )
            .map_err(unavailable)?;
        if used
            .checked_add(item.units.max(item.minimum))
            .is_none_or(|total| total > item.limit)
        {
            return Err(Capacity);
        }
        if item.units > 0 {
            let committed = (settling || item.attempt).then_some(now);
            tx.execute(
                "INSERT INTO charges VALUES(?,?,?,?)",
                params![id, item.account, item.units, committed],
            )
            .map_err(unavailable)?;
        }
    }
    Ok(())
}

impl Store for SqliteStore {
    fn reserve(&self, policy: &str, id: &str, plan: &Plan) -> Result<()> {
        self.transaction(policy, |tx, now| {
            let mut until = now + i64::from(self.lease_seconds);
            if let Some(exp) = plan.expires_at {
                until = until.min(i64::try_from(exp).map_err(|_| Invalid)?)
            }
            if tx
                .execute(
                    "INSERT OR IGNORE INTO deliveries VALUES(?,?,?,1)",
                    params![id, self.generation, until],
                )
                .map_err(unavailable)?
                == 0
            {
                return Err(Duplicate);
            }
            apply(tx, id, plan, now, false)
        })
    }
    fn settle(&self, policy: &str, id: &str, actual: &Plan) -> Result<()> {
        self.finish(policy, id, Some(actual))
    }
    fn cancel(&self, policy: &str, id: &str) -> Result<()> {
        self.finish(policy, id, None)
    }
}
