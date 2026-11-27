//! Change notices for policy implementations: the seam for events.
//!
//! Today types-registry publishes no change events, so whoever changes a
//! policy (the demo, a test, a control plane) calls [`PolicyChanges::notify`].
//! Later an event-broker consumer will call it instead. The shapes follow
//! event-broker: at-least-once delivery, and the consumer, not the broker,
//! keeps its position per `(topic, partition)`.
//!
//! A notice only says *when* to look. Whether anything changed is decided
//! by the entity's ETag, so duplicate and reordered notices are harmless.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::mpsc;

/// Where a notice sits in its stream (event-broker `Sequence` per
/// `(topic, partition)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedPosition {
    /// Topic (a GTS instance id in event-broker).
    pub topic: String,
    /// Partition within the topic.
    pub partition: u32,
    /// Sequence number within the partition.
    pub sequence: i64,
}

/// "Something about policy implementations may have changed."
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyChange {
    /// The instance that changed; `None` asks for a full reconcile.
    pub entity: Option<String>,
    /// Stream position, when the notice came from an ordered stream.
    pub position: Option<FeedPosition>,
}

impl PolicyChange {
    /// A notice about one instance, without a stream position.
    #[must_use]
    pub fn entity(id: impl Into<String>) -> Self {
        Self {
            entity: Some(id.into()),
            position: None,
        }
    }

    /// A request for a full reconcile.
    #[must_use]
    pub const fn everything() -> Self {
        Self {
            entity: None,
            position: None,
        }
    }

    /// Attaches a stream position.
    #[must_use]
    pub fn at(mut self, topic: impl Into<String>, partition: u32, sequence: i64) -> Self {
        self.position = Some(FeedPosition {
            topic: topic.into(),
            partition,
            sequence,
        });
        self
    }
}

/// How a notice relates to what was already processed on its partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// The next notice, or the first one seen.
    Next,
    /// Already processed (at-least-once redelivery).
    Duplicate,
    /// Notices were missed; only a full reconcile is safe.
    Gap,
}

/// The consumer's position per `(topic, partition)`; mirrors event-broker's
/// `OffsetStore`. In-memory here, so a restart starts from a full reconcile.
#[derive(Debug, Default)]
pub struct PositionStore {
    committed: Mutex<HashMap<(String, u32), i64>>,
}

impl PositionStore {
    /// Classifies `position` against the committed one.
    #[must_use]
    pub fn classify(&self, position: &FeedPosition) -> Delivery {
        let committed = self
            .committed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match committed.get(&(position.topic.clone(), position.partition)) {
            None => Delivery::Next,
            Some(last) if position.sequence <= *last => Delivery::Duplicate,
            Some(last) if position.sequence == last.saturating_add(1) => Delivery::Next,
            Some(_) => Delivery::Gap,
        }
    }

    /// Records `position` as processed. Never moves backwards.
    pub fn commit(&self, position: &FeedPosition) {
        let mut committed = self
            .committed
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let slot = committed
            .entry((position.topic.clone(), position.partition))
            .or_insert(position.sequence);
        *slot = (*slot).max(position.sequence);
    }
}

/// Capacity of the notice queue; on overflow notices are coalesced into one
/// full reconcile.
const QUEUE: usize = 1_024;

/// Sends change notices to `pbac-runtime`. Published in the `ClientHub`.
#[derive(Debug, Clone)]
pub struct PolicyChanges {
    tx: mpsc::Sender<PolicyChange>,
    overflow: Arc<AtomicBool>,
}

/// The receiving end, owned by the sync loop.
#[derive(Debug)]
pub struct PolicyChangeReceiver {
    pub(crate) rx: mpsc::Receiver<PolicyChange>,
    pub(crate) overflow: Arc<AtomicBool>,
}

impl PolicyChanges {
    /// A connected sender and receiver.
    #[must_use]
    pub fn channel() -> (Self, PolicyChangeReceiver) {
        let (tx, rx) = mpsc::channel(QUEUE);
        let overflow = Arc::new(AtomicBool::new(false));
        (
            Self {
                tx,
                overflow: Arc::clone(&overflow),
            },
            PolicyChangeReceiver { rx, overflow },
        )
    }

    /// Queues `change`. Never blocks: when the queue is full the notice is
    /// dropped and a full reconcile is scheduled instead, which covers it.
    /// Returns `false` when nothing will process notices any more (the sync
    /// loop has stopped).
    pub fn notify(&self, change: PolicyChange) -> bool {
        match self.tx.try_send(change) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.overflow.store(true, Ordering::Release);
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                tracing::warn!("policy change notice dropped: the sync loop is not running");
                false
            }
        }
    }
}

impl PolicyChangeReceiver {
    /// Whether notices were dropped since the last call.
    pub(crate) fn take_overflow(&self) -> bool {
        self.overflow.swap(false, Ordering::AcqRel)
    }
}

#[cfg(test)]
mod tests {
    use super::{Delivery, FeedPosition, PositionStore};

    fn at(sequence: i64) -> FeedPosition {
        FeedPosition {
            topic: "t".to_owned(),
            partition: 0,
            sequence,
        }
    }

    #[test]
    fn positions_detect_duplicates_and_gaps() {
        let store = PositionStore::default();
        assert_eq!(store.classify(&at(7)), Delivery::Next);
        store.commit(&at(7));
        assert_eq!(store.classify(&at(7)), Delivery::Duplicate);
        assert_eq!(store.classify(&at(3)), Delivery::Duplicate);
        assert_eq!(store.classify(&at(8)), Delivery::Next);
        assert_eq!(store.classify(&at(10)), Delivery::Gap);
        store.commit(&at(5));
        assert_eq!(
            store.classify(&at(8)),
            Delivery::Next,
            "commit never moves back"
        );
    }

    #[test]
    fn a_full_queue_turns_into_one_reconcile() {
        let (changes, receiver) = super::PolicyChanges::channel();
        for _ in 0..super::QUEUE + 10 {
            assert!(changes.notify(super::PolicyChange::everything()));
        }
        assert!(receiver.take_overflow());
        assert!(!receiver.take_overflow(), "the flag is consumed");
        drop(receiver);
        assert!(
            !changes.notify(super::PolicyChange::everything()),
            "loop gone"
        );
    }
}
