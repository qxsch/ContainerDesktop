//! The Mac's own GPU, read from the I/O Registry. macOS reports its load and memory there without administrator rights;
//! temperature and power it does not. Containers cannot use this GPU: Apple's Virtualization framework gives Linux VMs
//! no access to it.

use anyhow::{anyhow, Context, Result};
use cd_models::{GpuDevice, GpuSample};
use plist::{Dictionary, Value};
use std::time::Duration;

fn number(dict: &Dictionary, key: &str) -> Option<u64> {
    dict.get(key).and_then(|v| v.as_unsigned_integer().or_else(|| v.as_signed_integer().and_then(|n| n.try_into().ok())))
}

/// `model` is text on Apple silicon, and NUL-terminated bytes in some drivers.
fn model(dict: &Dictionary) -> Option<String> {
    let text = match dict.get("model")? {
        Value::String(s) => s.clone(),
        Value::Data(bytes) => String::from_utf8_lossy(bytes).trim_end_matches('\0').to_string(),
        _ => return None,
    };
    (!text.trim().is_empty()).then(|| text.trim().to_string())
}

/// The GPUs in the output of `ioreg -r -d 1 -c IOAccelerator -a`. `memory` is the Mac's own, which Apple GPUs share.
fn parse(output: &[u8], memory: u64) -> Result<Vec<GpuSample>> {
    // Without a GPU, such as in some virtual machines, ioreg prints nothing.
    if output.iter().all(u8::is_ascii_whitespace) {
        return Ok(Vec::new());
    }
    let list = Value::from_reader(std::io::Cursor::new(output)).context("macOS gave an unreadable list of GPUs")?;
    let list = list.as_array().ok_or_else(|| anyhow!("macOS gave an unexpected list of GPUs"))?;
    Ok(list
        .iter()
        .filter_map(Value::as_dictionary)
        .filter_map(|gpu| Some((gpu, gpu.get("PerformanceStatistics")?.as_dictionary()?)))
        .enumerate()
        .map(|(index, (gpu, stats))| {
            let name = model(gpu).unwrap_or_else(|| "Mac GPU".to_string());
            let own = number(gpu, "VRAM,totalMB").map(|mb| mb << 20);
            GpuSample {
                index: index as u32,
                uuid: number(gpu, "IORegistryEntryID").map(|id| format!("mac-{id:x}")).unwrap_or_else(|| format!("mac-{index}")),
                name: match number(gpu, "gpu-core-count") {
                    Some(cores) => format!("{name} ({cores} cores)"),
                    None => name,
                },
                util_percent: number(stats, "Device Utilization %").map(|p| p.min(100) as f64),
                mem_used: number(stats, "In use system memory").or_else(|| number(stats, "vramUsedBytes")).unwrap_or(0),
                mem_total: own.unwrap_or(memory),
                ..Default::default()
            }
        })
        .collect())
}

fn memory() -> u64 {
    let mut bytes: u64 = 0;
    let mut len = std::mem::size_of_val(&bytes);
    // SAFETY: `hw.memsize` is a 64-bit number, and `len` says how much room there is for it.
    let status = unsafe { libc::sysctlbyname(c"hw.memsize".as_ptr(), (&raw mut bytes).cast(), &mut len, std::ptr::null_mut(), 0) };
    if status == 0 { bytes } else { 0 }
}

pub async fn sample() -> Result<Vec<GpuSample>> {
    let mut ioreg = tokio::process::Command::new("/usr/sbin/ioreg");
    ioreg.args(["-r", "-d", "1", "-c", "IOAccelerator", "-a"]).kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(5), ioreg.output()).await.map_err(|_| anyhow!("macOS did not answer in time"))??;
    parse(&output.stdout, memory())
}

pub async fn devices() -> Vec<GpuDevice> {
    let samples = sample().await.unwrap_or_default();
    samples.into_iter().map(|s| GpuDevice { index: s.index, uuid: s.uuid, name: s.name, memory_total: s.mem_total }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(gpus: &str) -> Vec<u8> {
        format!(r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><array>{gpus}</array></plist>"#).into_bytes()
    }

    #[test]
    fn apple_gpus_share_the_macs_memory() {
        let gpu = list(
            "<dict><key>model</key><string>Apple M3 Max</string><key>gpu-core-count</key><integer>30</integer>\
             <key>IORegistryEntryID</key><integer>4294968600</integer>\
             <key>PerformanceStatistics</key><dict><key>Device Utilization %</key><integer>29</integer>\
             <key>In use system memory</key><integer>1839235072</integer></dict></dict>",
        );
        let gpus = parse(&gpu, 64 << 30).unwrap();
        assert_eq!(gpus.len(), 1);
        assert_eq!((gpus[0].name.as_str(), gpus[0].util_percent), ("Apple M3 Max (30 cores)", Some(29.0)));
        assert_eq!((gpus[0].mem_used, gpus[0].mem_total), (1_839_235_072, 64 << 30));
        assert_eq!((gpus[0].temp_c, gpus[0].power_w), (None, None));
    }

    #[test]
    fn cards_with_their_own_memory_and_entries_without_statistics() {
        let gpus = list(
            "<dict><key>model</key><data>QU1EIFJhZGVvbgA=</data><key>VRAM,totalMB</key><integer>4096</integer>\
             <key>PerformanceStatistics</key><dict><key>vramUsedBytes</key><integer>1024</integer></dict></dict>\
             <dict><key>model</key><string>idle</string></dict>",
        );
        let gpus = parse(&gpus, 16 << 30).unwrap();
        assert_eq!(gpus.len(), 1);
        assert_eq!((gpus[0].name.as_str(), gpus[0].util_percent), ("AMD Radeon", None));
        assert_eq!((gpus[0].mem_used, gpus[0].mem_total), (1024, 4 << 30));
    }

    #[test]
    fn a_mac_without_a_gpu_has_none_and_garbage_is_an_error() {
        assert!(parse(b"\n", 1).unwrap().is_empty());
        assert!(parse(b"not a list", 1).is_err());
    }
}
