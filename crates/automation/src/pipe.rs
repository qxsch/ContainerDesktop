use super::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::{NamedPipeServer, ServerOptions},
    time::{sleep, timeout},
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES,
    },
};

fn bind(first: bool) -> Result<NamedPipeServer> {
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 0,
    };
    // Protected DACL, owner rights only. Reject remote clients even if authenticated.
    let sddl: Vec<u16> = "D:P(A;;GA;;;OW)\0".encode_utf16().collect();
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut sa.lpSecurityDescriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        let pipe = ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(
                pipe_name(),
                (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
            );
        LocalFree(sa.lpSecurityDescriptor);
        Ok(pipe?)
    }
}

pub async fn listen(broker: Arc<Broker>) {
    let mut changed = broker.changed.subscribe();
    loop {
        if changed.wait_for(|v| *v).await.is_err() {
            return;
        }
        let result = accept(&broker, &mut changed).await;
        if let Err(e) = result {
            broker.state.lock().unwrap().error = Some(format!("MCP listener: {e}"));
            sleep(Duration::from_secs(2)).await;
        }
    }
}

async fn accept(broker: &Arc<Broker>, changes: &mut watch::Receiver<bool>) -> Result<()> {
    let mut pipe = bind(true)?;
    broker.state.lock().unwrap().error = None;
    let limit = Arc::new(tokio::sync::Semaphore::new(32));
    loop {
        tokio::select! {
            _ = changes.wait_for(|v| !*v) => return Ok(()),
            result = pipe.connect() => result?,
        }
        let next = bind(false)?;
        if let Ok(permit) = limit.clone().try_acquire_owned() {
            let broker = broker.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(e) = session(&broker, pipe).await {
                    if !e.downcast_ref::<std::io::Error>().is_some_and(|e| {
                        matches!(
                            e.kind(),
                            std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::UnexpectedEof
                        )
                    }) {
                        broker.state.lock().unwrap().log(
                            "IPC",
                            "Connection closed",
                            &e.to_string(),
                        );
                    }
                }
            });
        }
        pipe = next;
    }
}

async fn session(broker: &Arc<Broker>, mut pipe: NamedPipeServer) -> Result<()> {
    let mut changes = broker.changed.subscribe();
    let mut token = [0; 64];
    timeout(Duration::from_secs(5), pipe.read_exact(&mut token)).await??;
    let client = hash(token);
    let id = random::<16>()?;
    let mode = {
        let mut s = broker.state.lock().unwrap();
        if let Some(mode) = s.client_mode(&client).filter(|_| s.settings.enabled) {
            s.sessions.insert(id.clone(), client.clone());
            s.log(
                if mode == 3 { "Sandbox agent" } else { &client },
                "Connected",
                "ok",
            );
            mode
        } else {
            s.log("IPC", "Unknown pairing", "denied");
            0
        }
    };
    if mode == 0 {
        pipe.write_u8(0).await?;
        return Ok(());
    }
    let result: Result<()> = async {
        pipe.write_u8(mode).await?;
        loop {
            // A settings update must not discard a partially read length prefix.
            let len = {
                let prefix = pipe.read_u32();
                tokio::pin!(prefix);
                loop {
                    tokio::select! {
                        _ = changes.changed() => {
                            if !broker.state.lock().unwrap().connected(&client, &id) { return Ok(()); }
                        }
                        len = &mut prefix => break len? as usize,
                    }
                }
            };
            ensure!(len <= MAX_REQUEST, "Oversize request");
            let mut bytes = vec![0; len];
            timeout(Duration::from_secs(5), pipe.read_exact(&mut bytes)).await??;
            let call = serde_json::from_slice(&bytes).context("Invalid MCP call")?;
            let result = broker.dispatch(&client, &id, call).await.map_err(|e| e.to_string());
            let mut reply = serde_json::to_vec(&result)?;
            if reply.len() > MAX_RESPONSE {
                reply = serde_json::to_vec(&Err::<Value,_>("Result exceeds 512 KiB; narrow the request"))?;
            }
            timeout(Duration::from_secs(10), async {
                pipe.write_u32(reply.len() as u32).await?;
                pipe.write_all(&reply).await
            }).await??;
        }
    }.await;
    let mut s = broker.state.lock().unwrap();
    s.sessions.remove(&id);
    s.grants.remove(&id);
    s.log(
        if mode == 3 { "Sandbox agent" } else { &client },
        "Disconnected",
        "ok",
    );
    result
}
