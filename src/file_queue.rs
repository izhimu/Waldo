//! Per-file async mutex queue to serialize mutations (`write` / `edit`) targeting the same path.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::sync::Mutex as AsyncMutex;

const IDLE_PRUNE_THRESHOLD: usize = 128;

#[derive(Default)]
pub struct FileMutationQueue {
    locks: Mutex<HashMap<PathBuf, Arc<AsyncMutex<()>>>>,
}

impl FileMutationQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn lock(&self, path: &Path) -> tokio::sync::OwnedMutexGuard<()> {
        let mutex = {
            let mut map = self.locks.lock().expect("file queue lock poisoned");
            if map.len() >= IDLE_PRUNE_THRESHOLD {
                map.retain(|_, arc| Arc::strong_count(arc) > 1);
            }
            map.entry(path.to_path_buf())
                .or_insert_with(|| Arc::new(AsyncMutex::new(())))
                .clone()
        };
        mutex.lock_owned().await
    }
}
