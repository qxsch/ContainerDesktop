//! The restore handshake: the guest reports the transaction of its restore, which `cdsbx-vmm` delivered with its
//! activation, and the host checks it against the transaction it chose.

use super::process::ProcessRef;
use nvx::guest_restore::{GuestRestoreReady, TransactionId};

/// What cdsbx supplies to a restore: its transaction.
pub struct GuestRestoreRecord {
    pub(crate) transaction: TransactionId,
}

impl GuestRestoreRecord {
    pub fn encode(&self) -> Vec<u8> {
        self.transaction.as_bytes().to_vec()
    }
}

pub enum RestoreInput {
    Spawned(ProcessRef),
    ReadyEvent(Vec<u8>),
    Connected,
    GuestReady(GuestRestoreReady),
}

pub enum RestoreAction {
    Done,
    Fail(anyhow::Error),
    AwaitReadyEvent,
    Connect,
    RequestReady,
    /// Never produced on macOS; NVX has more actions than this backend needs.
    #[allow(dead_code)]
    Unsupported,
}

enum Step {
    Spawn,
    Connect,
    Ready,
    Done,
    Failed,
}

pub struct RestoreMachine {
    transaction: TransactionId,
    step: Step,
    pending: Option<RestoreAction>,
}

impl RestoreMachine {
    pub fn new(record: &GuestRestoreRecord) -> Self {
        Self { transaction: record.transaction, step: Step::Spawn, pending: None }
    }

    pub fn input(&mut self, input: RestoreInput) {
        let (step, action) = match (&self.step, input) {
            (Step::Spawn, RestoreInput::Spawned(_)) => (Step::Connect, RestoreAction::Connect),
            (Step::Connect, RestoreInput::Connected) => (Step::Ready, RestoreAction::RequestReady),
            (Step::Ready, RestoreInput::GuestReady(ready)) if ready.transaction == Some(self.transaction) => {
                (Step::Done, RestoreAction::Done)
            }
            (Step::Ready, RestoreInput::GuestReady(_)) => (
                Step::Failed,
                RestoreAction::Fail(anyhow::anyhow!("the guest reports another restore than this one")),
            ),
            _ => (Step::Failed, RestoreAction::Fail(anyhow::anyhow!("unexpected restore input"))),
        };
        self.step = step;
        self.pending = Some(action);
    }

    pub fn next_action(&mut self) -> Option<RestoreAction> {
        self.pending.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me() -> ProcessRef {
        ProcessRef::of(std::process::id()).unwrap()
    }

    #[test]
    fn accepts_only_its_own_transaction() {
        let tx = TransactionId::from_bytes([7; 16]);
        let record = GuestRestoreRecord { transaction: tx };
        assert_eq!(record.encode(), vec![7; 16]);
        let mut machine = RestoreMachine::new(&record);
        machine.input(RestoreInput::Spawned(me()));
        assert!(matches!(machine.next_action(), Some(RestoreAction::Connect)));
        machine.input(RestoreInput::Connected);
        assert!(matches!(machine.next_action(), Some(RestoreAction::RequestReady)));
        machine.input(RestoreInput::GuestReady(GuestRestoreReady { transaction: Some(tx) }));
        assert!(matches!(machine.next_action(), Some(RestoreAction::Done)));

        let mut other = RestoreMachine::new(&record);
        other.input(RestoreInput::Spawned(me()));
        other.next_action();
        other.input(RestoreInput::Connected);
        other.next_action();
        other.input(RestoreInput::GuestReady(GuestRestoreReady { transaction: None }));
        assert!(matches!(other.next_action(), Some(RestoreAction::Fail(_))));
    }
}
