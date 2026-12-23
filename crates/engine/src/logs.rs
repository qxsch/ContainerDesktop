//! Streaming container logs, split into lines and flushed in small batches.

use crate::client::Engine;
use bollard::container::LogOutput;
use bollard::query_parameters as qp;
use cd_models::{LogBatch, LogLine, LogTarget};
use futures_util::StreamExt;
use std::time::Duration;
use tokio::task::JoinHandle;

#[derive(Default)]
struct Splitter {
    partial: String,
}

impl Splitter {
    fn push(&mut self, chunk: &[u8], stderr: bool, timestamps: bool, out: &mut Vec<LogLine>) {
        self.partial.push_str(&String::from_utf8_lossy(chunk));
        while let Some(pos) = self.partial.find('\n') {
            let line: String = self.partial.drain(..=pos).collect();
            out.push(make_line(line.trim_end_matches(['\n', '\r']), stderr, timestamps));
        }
    }

    fn finish(&mut self, stderr: bool, timestamps: bool, out: &mut Vec<LogLine>) {
        if !self.partial.is_empty() {
            let line = std::mem::take(&mut self.partial);
            out.push(make_line(line.trim_end_matches('\r'), stderr, timestamps));
        }
    }
}

fn make_line(raw: &str, stderr: bool, timestamps: bool) -> LogLine {
    if timestamps {
        if let Some((ts, rest)) = raw.split_once(' ') {
            if ts.len() >= 20 && ts.as_bytes()[0].is_ascii_digit() && ts.contains('T') {
                return LogLine { ts: Some(ts.to_string()), text: rest.to_string(), stderr, source: None };
            }
        }
    }
    LogLine { ts: None, text: raw.to_string(), stderr, source: None }
}

/// A finite snapshot, independent of the UI's long-lived follow streams.
pub async fn recent(engine: &Engine, id: &str, tail: u32) -> anyhow::Result<Vec<LogLine>> {
    let options = qp::LogsOptionsBuilder::default()
        .stdout(true)
        .stderr(true)
        .timestamps(true)
        .follow(false)
        .tail(&tail.to_string())
        .build();
    let mut stream = engine.docker().logs(id, Some(options));
    let mut stdout = Splitter::default();
    let mut stderr = Splitter::default();
    let mut lines = Vec::new();
    let mut bytes = 0;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        bytes += chunk.as_ref().len();
        anyhow::ensure!(bytes <= 256 * 1024, "Log snapshot too large; reduce tail");
        let err = matches!(chunk, LogOutput::StdErr { .. });
        let split = if err { &mut stderr } else { &mut stdout };
        split.push(chunk.as_ref(), err, true, &mut lines);
    }
    stdout.finish(false, true, &mut lines);
    stderr.finish(true, true, &mut lines);
    Ok(lines)
}

pub fn spawn<F>(
    engine: Engine,
    id: String,
    stream_id: String,
    tail: Option<u32>,
    timestamps: bool,
    emit: F,
) -> JoinHandle<()>
where
    F: Fn(LogBatch) + Send + Sync + 'static,
{
    tokio::spawn(async move {
        let tail = tail.map(|n| n.to_string()).unwrap_or_else(|| "all".to_string());
        let opts = qp::LogsOptionsBuilder::default()
            .stdout(true)
            .stderr(true)
            .follow(true)
            .timestamps(timestamps)
            .tail(&tail)
            .build();
        let docker = engine.docker().clone();
        let mut stream = Box::pin(docker.logs(&id, Some(opts)));

        let (mut out_split, mut err_split) = (Splitter::default(), Splitter::default());
        let mut pending: Vec<LogLine> = Vec::new();
        let mut tick = tokio::time::interval(Duration::from_millis(60));

        loop {
            tokio::select! {
                item = stream.next() => match item {
                    Some(Ok(LogOutput::StdErr { message })) =>
                        err_split.push(&message, true, timestamps, &mut pending),
                    Some(Ok(LogOutput::StdOut { message } | LogOutput::Console { message })) =>
                        out_split.push(&message, false, timestamps, &mut pending),
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        pending.push(LogLine {
                            ts: None,
                            text: format!("[log stream error: {e}]"),
                            stderr: true,
                            source: None,
                        });
                        break;
                    }
                    None => break,
                },
                _ = tick.tick() => {
                    if !pending.is_empty() {
                        emit(LogBatch {
                            stream_id: stream_id.clone(),
                            lines: std::mem::take(&mut pending),
                            ended: false,
                        });
                    }
                }
            }
        }

        out_split.finish(false, timestamps, &mut pending);
        err_split.finish(true, timestamps, &mut pending);
        emit(LogBatch { stream_id, lines: pending, ended: true });
    })
}

struct AbortOnDrop(Vec<JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for handle in &self.0 {
            handle.abort();
        }
    }
}

/// Follows several containers as one stream, each line tagged with its target's label. The backlog is merged
/// in timestamp order, so a Compose project's history reads as one timeline. Aborting the returned task stops
/// every container's stream.
pub fn spawn_merged<F>(engine: Engine, targets: Vec<LogTarget>, stream_id: String, tail: Option<u32>, timestamps: bool, emit: F) -> JoinHandle<()>
where
    F: Fn(LogBatch) + Send + Sync + 'static,
{
    tokio::spawn(async move {
        let total = targets.len();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(usize, LogBatch)>();
        // Timestamps are always fetched so the backlog can be ordered; they are dropped again if not wanted.
        let children = targets
            .iter()
            .enumerate()
            .map(|(i, target)| {
                let tx = tx.clone();
                spawn(engine.clone(), target.id.clone(), String::new(), tail, true, move |batch| {
                    let _ = tx.send((i, batch));
                })
            })
            .collect();
        drop(tx);
        let _children = AbortOnDrop(children);
        let tag = |i: usize, lines: Vec<LogLine>| -> Vec<LogLine> {
            lines
                .into_iter()
                .map(|mut line| {
                    line.source = Some(targets[i].label.clone());
                    line
                })
                .collect()
        };
        let strip = |mut lines: Vec<LogLine>| {
            if !timestamps {
                lines.iter_mut().for_each(|l| l.ts = None);
            }
            lines
        };

        let mut ended = 0;
        let mut backlog = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(400);
        while ended < total {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some((i, batch))) => {
                    ended += usize::from(batch.ended);
                    backlog.extend(tag(i, batch.lines));
                }
                Ok(None) | Err(_) => break,
            }
        }
        backlog.sort_by(|a: &LogLine, b: &LogLine| a.ts.cmp(&b.ts));
        emit(LogBatch { stream_id: stream_id.clone(), lines: strip(backlog), ended: ended >= total });
        while ended < total {
            let Some((i, batch)) = rx.recv().await else { break };
            ended += usize::from(batch.ended);
            emit(LogBatch { stream_id: stream_id.clone(), lines: strip(tag(i, batch.lines)), ended: ended >= total });
        }
    })
}
