//! Interactive desktop equivalent of `cdsbx attach`. The caller selects an
//! instance, never a host executable or a replacement guest command.
use super::*;
use cdsbx::{State as VmState, Streams};
use std::sync::mpsc::{Receiver, TryRecvError};

struct Console<F> {
    size: (u16, u16),
    input: Receiver<AgentInput>,
    write: F,
    cancelled: bool,
}

impl<F: FnMut(&[u8]) -> Result<()>> Streams for Console<F> {
    fn terminal(&self) -> Option<(u16, u16)> {
        Some(self.size)
    }

    fn poll(&mut self) -> Result<Option<AgentInput>> {
        match self.input.try_recv() {
            Ok(input) => Ok(Some(input)),
            Err(TryRecvError::Disconnected) if !self.cancelled => {
                self.cancelled = true;
                Ok(Some(AgentInput::Cancel))
            }
            Err(_) => Ok(None),
        }
    }

    fn output(&mut self, _: bool, bytes: &[u8]) -> Result<()> {
        (self.write)(bytes)
    }
}

impl Broker {
    pub fn launch_agent(
        &self,
        name: &str,
        id: &str,
        size: (u16, u16),
        input: Receiver<AgentInput>,
        write: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<i32> {
        ensure!(
            !self
                .state
                .lock()
                .unwrap()
                .jobs
                .iter()
                .any(|j| j.job.id == name && j.job.active()),
            "Select a persistent sandbox, not a job"
        );
        let host = self.host()?;
        let vm = host.inspect(name)?;
        ensure!(
            host.execution_id(name)? == id,
            "Sandbox changed; refresh first"
        );
        ensure!(
            vm.config.agent.is_some() && !vm.config.command.is_empty(),
            "Choose a profile with runtime.agent and runtime.command"
        );
        match vm.state {
            VmState::Paused => bail!("Resume the sandbox first"),
            VmState::Stopped => {
                let mut guards = self.guards.lock().unwrap();
                guards.insert(name.into(), host.start_checked(name, id)?);
            }
            VmState::Running => {}
        }
        let mut console = Console {
            size,
            input,
            write,
            cancelled: false,
        };
        host.exec_checked(name, &vm.config.command, &mut console, Some(id))
    }
}

#[test]
fn terminal_forwards_input_resize_and_close() -> Result<()> {
    let (tx, input) = std::sync::mpsc::channel();
    let mut bytes = vec![];
    let mut io = Console {
        size: (80, 24),
        input,
        cancelled: false,
        write: |data: &[u8]| {
            bytes.extend_from_slice(data);
            Ok(())
        },
    };
    assert_eq!(io.terminal(), Some((80, 24)));
    tx.send(AgentInput::Keys(vec![13]))?;
    tx.send(AgentInput::Resize(120, 40))?;
    assert!(matches!(io.poll()?, Some(AgentInput::Keys(k)) if k == [13]));
    assert!(matches!(io.poll()?, Some(AgentInput::Resize(120, 40))));
    io.output(false, b"prompt")?;
    drop(tx);
    assert!(matches!(io.poll()?, Some(AgentInput::Cancel)));
    assert!(io.poll()?.is_none());
    assert_eq!(bytes, b"prompt");
    Ok(())
}
