//! In-flight budget credits. Only the owning ledger lock can create a hold
//! or exchange it for actual usage. Cancellation can only lower the counter.
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex, OnceLock, Weak,
};

#[derive(Default, Debug)]
pub(crate) struct Counter(Option<Arc<AtomicU64>>);

impl Counter {
    pub fn pending(&self) -> u64 {
        self.0.as_ref().map_or(0, |v| v.load(Ordering::Relaxed))
    }

    // Caller checks capacity for every affected account before incrementing.
    pub fn reserve(&mut self, amount: u64, holds: &mut Vec<Hold>) {
        if amount == 0 {
            return;
        }
        let counter = self.0.get_or_insert_with(Default::default);
        counter.fetch_add(amount, Ordering::Relaxed);
        holds.push(Hold(counter.clone(), amount));
    }
}

#[derive(Debug)]
pub(crate) struct Hold(Arc<AtomicU64>, u64);
impl Drop for Hold {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::Relaxed);
    }
}

#[derive(Default, Debug)]
pub(crate) struct Holds {
    pub tasks: Vec<Hold>,
    pub rolling: Vec<Hold>,
    pub generation: Option<Weak<()>>,
}

// Clones made after admission share one settlement. The last drop cancels
// unfinished work. Unconfigured requests never allocate this shared state.
#[derive(Default, Debug, Clone)]
pub(crate) struct Pending(OnceLock<Arc<Mutex<Option<Holds>>>>);
impl Pending {
    pub fn attach(&self, holds: Holds) -> bool {
        if holds.tasks.is_empty() && holds.rolling.is_empty() {
            return true;
        }
        self.0.set(Arc::new(Mutex::new(Some(holds)))).is_ok()
    }
    pub fn take(&self) -> Option<Holds> {
        match self.0.get() {
            None => Some(Holds::default()),
            Some(inner) => inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(),
        }
    }
}
