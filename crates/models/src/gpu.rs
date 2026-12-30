//! GPUs for containers: what an engine offers, what a container asks for, live measurements, and which
//! measurements can honestly be attributed to one container.
//!
//! Two scopes are kept apart on purpose. A *device* measurement (utilization, memory in use) describes the whole GPU,
//! including processes outside the containers, such as Windows apps on a WSL 2 engine. A measurement is only shown
//! for a *container* when the GPU is assigned to that container alone; see [`attribution`].

use serde::{Deserialize, Serialize};

/// Driver capabilities a container can ask for next to the always-present `compute` and `utility`.
pub const GPU_CAPABILITIES: [&str; 4] = ["video", "graphics", "display", "compat32"];

/// How the engine hands a GPU to a container.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum GpuPath {
    /// The NVIDIA container toolkit through the engine's device drivers, like `docker run --gpus`.
    #[default]
    Runtime,
    /// A CDI device (`nvidia.com/gpu=0`), like `docker run --device nvidia.com/gpu=0`.
    Cdi,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum GpuSelection {
    /// No GPU.
    #[default]
    None,
    /// Every GPU of the engine.
    All,
    /// This many GPUs; the runtime chooses, or CDI requests consecutive indices from zero.
    Count(u32),
    /// These GPUs, by index or UUID.
    Devices(Vec<String>),
}

/// The GPUs a container asks for when it is created, and what an existing container was given.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct GpuRequest {
    pub selection: GpuSelection,
    /// Capabilities beyond `compute` and `utility`; see [`GPU_CAPABILITIES`].
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub path: GpuPath,
}

fn valid_device_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 80 && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

impl GpuRequest {
    pub fn is_requested(&self) -> bool {
        self.selection != GpuSelection::None
    }

    pub fn validate(&self) -> Result<(), String> {
        match &self.selection {
            GpuSelection::None => return Ok(()),
            GpuSelection::All => {}
            GpuSelection::Count(n) => {
                if *n == 0 {
                    return Err("Ask for at least one GPU.".to_string());
                }
                if *n > 64 {
                    return Err("That is more GPUs than an engine has.".to_string());
                }
            }
            GpuSelection::Devices(ids) => {
                if ids.is_empty() {
                    return Err("Pick at least one GPU.".to_string());
                }
                for (i, id) in ids.iter().enumerate() {
                    if !valid_device_id(id) {
                        return Err(format!("\"{id}\" is not a GPU index or UUID."));
                    }
                    if ids[..i].contains(id) {
                        return Err(format!("GPU {id} is picked twice."));
                    }
                }
            }
        }
        for capability in &self.capabilities {
            if !GPU_CAPABILITIES.contains(&capability.as_str()) {
                return Err(format!("{capability} is not a GPU capability ({}).", GPU_CAPABILITIES.join(", ")));
            }
        }
        Ok(())
    }

    /// Whether the engine in `report` can fill the request.
    pub fn check_against(&self, report: &GpuReport) -> Result<(), String> {
        self.validate()?;
        if !self.is_requested() {
            return Ok(());
        }
        if !report.ready() {
            return Err(report.summary.clone());
        }
        match &self.selection {
            GpuSelection::Count(n) if *n as usize > report.devices.len() => {
                Err(format!("The engine has {} GPU{}, not {n}.", report.devices.len(), if report.devices.len() == 1 { "" } else { "s" }))
            }
            GpuSelection::Devices(ids) => match ids.iter().find(|id| report.device(id).is_none()) {
                Some(missing) => Err(format!("The engine has no GPU {missing}.")),
                None => Ok(()),
            },
            _ => Ok(()),
        }
    }

    /// A short phrase for a badge or a summary.
    pub fn describe(&self) -> String {
        match &self.selection {
            GpuSelection::None => "No GPU".to_string(),
            GpuSelection::All => "All GPUs".to_string(),
            GpuSelection::Count(1) => "1 GPU".to_string(),
            GpuSelection::Count(n) => format!("{n} GPUs"),
            GpuSelection::Devices(ids) => format!("GPU {}", ids.join(", ")),
        }
    }
}

/// What a probe of the engine found.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum GpuStatus {
    /// A test container got an NVIDIA GPU.
    Ready,
    /// The engine reports no GPU runtime, so no test container was started. Checking again forces one.
    #[default]
    NotDetected,
    /// A test container could not get a GPU device driver: the NVIDIA container toolkit is missing from the engine.
    NoRuntime,
    /// The toolkit is there, but the engine sees no working GPU or driver.
    NoDevice,
    /// The engine cannot hand GPUs to containers at all, such as Windows containers.
    Unsupported,
    /// The check itself could not finish.
    Failed,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum GpuCheckState {
    Pass,
    Warn,
    Fail,
    #[default]
    Info,
}

/// One line of the compatibility checklist.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct GpuCheck {
    pub title: String,
    pub state: GpuCheckState,
    pub detail: String,
    /// What to do about a failure, empty when nothing is needed.
    #[serde(default)]
    pub fix: String,
}

impl GpuCheck {
    pub fn new(title: &str, state: GpuCheckState, detail: impl Into<String>) -> Self {
        Self { title: title.to_string(), state, detail: detail.into(), fix: String::new() }
    }

    pub fn fix(mut self, fix: &str) -> Self {
        self.fix = fix.to_string();
        self
    }
}

/// A GPU as the engine sees it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct GpuDevice {
    pub index: u32,
    pub uuid: String,
    pub name: String,
    pub memory_total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct GpuReport {
    pub status: GpuStatus,
    /// One sentence for the user.
    pub summary: String,
    /// The engine context this describes.
    pub context: String,
    pub checked_ms: i64,
    /// A test container ran (the checks that need no container are always made).
    pub probed: bool,
    pub path: GpuPath,
    pub devices: Vec<GpuDevice>,
    pub driver_version: String,
    pub runtimes: Vec<String>,
    /// The engine runs in WSL 2, where the GPU is shared with Windows.
    pub wsl: bool,
    pub checks: Vec<GpuCheck>,
    /// The devices are the Mac's own GPU. The app can measure it, but the engine's containers cannot use it.
    #[serde(default)]
    pub host: bool,
}

impl GpuReport {
    pub fn ready(&self) -> bool {
        self.status == GpuStatus::Ready && !self.devices.is_empty()
    }

    /// There is a GPU to show, whether containers can use it or not.
    pub fn measurable(&self) -> bool {
        self.ready() || (self.host && !self.devices.is_empty())
    }

    /// A device by index or UUID.
    pub fn device(&self, id: &str) -> Option<&GpuDevice> {
        self.devices.iter().find(|d| d.index.to_string() == id || d.uuid.eq_ignore_ascii_case(id))
    }
}

/// One GPU at one moment. Everything describes the whole device.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct GpuSample {
    pub index: u32,
    pub uuid: String,
    pub name: String,
    /// Share of the last sample period in which a kernel ran, 0 to 100. Not how much of the chip is busy.
    pub util_percent: Option<f64>,
    /// Allocated video memory in bytes.
    pub mem_used: u64,
    pub mem_total: u64,
    pub temp_c: Option<f64>,
    pub power_w: Option<f64>,
    pub power_limit_w: Option<f64>,
}

impl GpuSample {
    pub fn mem_percent(&self) -> f64 {
        if self.mem_total == 0 { 0.0 } else { self.mem_used as f64 / self.mem_total as f64 * 100.0 }
    }
}

/// A running container that was given GPUs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct GpuAssignment {
    pub id: String,
    pub name: String,
    pub request: GpuRequest,
}

/// The measurements of every GPU plus who may use them.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct GpuSnapshot {
    pub endpoint: String,
    pub ts_ms: i64,
    pub devices: Vec<GpuSample>,
    /// Running containers with a GPU; only containers that were asked for GPUs are listed.
    pub assignments: Vec<GpuAssignment>,
    /// Why no measurement came, empty when it did.
    #[serde(default)]
    pub error: String,
}

/// Whether a device's numbers belong to one container.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GpuScope {
    /// No other running container can use the GPU. The numbers are still the whole device, so they also include
    /// anything outside the containers that uses it.
    Exclusive,
    /// Other running containers may use the GPU too; the numbers cannot be split between them.
    Shared,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GpuDeviceScope {
    pub index: u32,
    pub scope: GpuScope,
    /// The other running containers that may use the device.
    pub others: Vec<String>,
}

/// What can be said about one container's GPU usage.
#[derive(Debug, Clone, PartialEq)]
pub enum GpuAttribution {
    /// The container has no GPU.
    NoGpu,
    /// The container asked for some of several GPUs and the engine chose which; the choice is not visible.
    Unknown { count: u32 },
    Devices(Vec<GpuDeviceScope>),
}

/// The device indexes a request can use, or `None` when that cannot be told (the engine picks among several GPUs, or a
/// device id is not one of the known GPUs).
fn resolve(request: &GpuRequest, devices: &[GpuSample]) -> Option<Vec<u32>> {
    let all = || devices.iter().map(|d| d.index).collect::<Vec<_>>();
    match &request.selection {
        GpuSelection::None => Some(Vec::new()),
        GpuSelection::All => Some(all()),
        GpuSelection::Count(n) if *n as usize >= devices.len() => Some(all()),
        GpuSelection::Count(_) => None,
        GpuSelection::Devices(ids) => {
            let mut found = Vec::new();
            for id in ids {
                let device = devices.iter().find(|d| d.index.to_string() == *id || d.uuid.eq_ignore_ascii_case(id))?;
                if !found.contains(&device.index) {
                    found.push(device.index);
                }
            }
            Some(found)
        }
    }
}

/// Which GPUs `container` can use and whether it has each of them to itself. Only running containers should be in
/// `assignments`.
pub fn attribution(container: &str, devices: &[GpuSample], assignments: &[GpuAssignment]) -> GpuAttribution {
    let Some(own) = assignments.iter().find(|a| a.id == container) else { return GpuAttribution::NoGpu };
    if !own.request.is_requested() {
        return GpuAttribution::NoGpu;
    }
    let Some(mine) = resolve(&own.request, devices) else {
        let count = match own.request.selection {
            GpuSelection::Count(n) => n,
            _ => 0,
        };
        return GpuAttribution::Unknown { count };
    };
    let scopes = mine
        .into_iter()
        .map(|index| {
            let others: Vec<String> = assignments
                .iter()
                .filter(|other| other.id != container && other.request.is_requested())
                .filter(|other| resolve(&other.request, devices).is_none_or(|theirs| theirs.contains(&index)))
                .map(|other| other.name.clone())
                .collect();
            GpuDeviceScope { index, scope: if others.is_empty() { GpuScope::Exclusive } else { GpuScope::Shared }, others }
        })
        .collect();
    GpuAttribution::Devices(scopes)
}

/// The running containers that can use GPU `index`, by name, and whether each surely does: a container that asked for
/// some of several GPUs may be on any of them.
pub fn users(index: u32, devices: &[GpuSample], assignments: &[GpuAssignment]) -> Vec<(String, bool)> {
    assignments
        .iter()
        .filter(|a| a.request.is_requested())
        .filter_map(|a| match resolve(&a.request, devices) {
            Some(own) => own.contains(&index).then(|| (a.name.clone(), true)),
            None => Some((a.name.clone(), false)),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(index: u32) -> GpuSample {
        GpuSample { index, uuid: format!("GPU-0000000{index}-aaaa"), name: format!("RTX {index}"), mem_total: 8 << 30, ..Default::default() }
    }

    fn request(selection: GpuSelection) -> GpuRequest {
        GpuRequest { selection, ..Default::default() }
    }

    fn assigned(id: &str, selection: GpuSelection) -> GpuAssignment {
        GpuAssignment { id: id.into(), name: format!("{id}-name"), request: request(selection) }
    }

    fn ready(count: u32) -> GpuReport {
        GpuReport {
            status: GpuStatus::Ready,
            summary: "ok".into(),
            devices: (0..count).map(|i| GpuDevice { index: i, uuid: format!("GPU-0000000{i}-aaaa"), name: "RTX".into(), memory_total: 1 }).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn a_request_without_gpus_needs_nothing() {
        let none = GpuRequest::default();
        assert!(!none.is_requested());
        assert!(none.validate().is_ok());
        assert!(none.check_against(&GpuReport::default()).is_ok());
    }

    #[test]
    fn requests_are_validated() {
        assert!(request(GpuSelection::All).validate().is_ok());
        assert!(request(GpuSelection::Count(0)).validate().is_err());
        assert!(request(GpuSelection::Count(65)).validate().is_err());
        assert!(request(GpuSelection::Devices(vec![])).validate().is_err());
        assert!(request(GpuSelection::Devices(vec!["0".into(), "GPU-1234-ab".into()])).validate().is_ok());
        assert!(request(GpuSelection::Devices(vec!["0,1".into()])).validate().unwrap_err().contains("not a GPU index"));
        assert!(request(GpuSelection::Devices(vec!["0".into(), "0".into()])).validate().unwrap_err().contains("twice"));
        let mut wanted = request(GpuSelection::All);
        wanted.capabilities = vec!["video".into()];
        assert!(wanted.validate().is_ok());
        wanted.capabilities = vec!["root".into()];
        assert!(wanted.validate().unwrap_err().contains("capability"));
    }

    #[test]
    fn requests_are_checked_against_what_the_engine_has() {
        let one = ready(1);
        assert!(request(GpuSelection::All).check_against(&one).is_ok());
        assert!(request(GpuSelection::Count(2)).check_against(&one).unwrap_err().contains("1 GPU, not 2"));
        assert!(request(GpuSelection::Devices(vec!["0".into()])).check_against(&one).is_ok());
        assert!(request(GpuSelection::Devices(vec!["gpu-00000000-AAAA".into()])).check_against(&one).is_ok());
        assert!(request(GpuSelection::Devices(vec!["3".into()])).check_against(&one).unwrap_err().contains("no GPU 3"));
        let mut broken = GpuReport { status: GpuStatus::NoRuntime, summary: "no toolkit".into(), ..Default::default() };
        assert_eq!(request(GpuSelection::All).check_against(&broken).unwrap_err(), "no toolkit");
        broken.status = GpuStatus::Ready;
        assert!(request(GpuSelection::All).check_against(&broken).is_err(), "a ready engine without devices has nothing to give");
    }

    #[test]
    fn a_request_survives_the_wire() {
        let wanted = GpuRequest { selection: GpuSelection::Devices(vec!["0".into()]), capabilities: vec!["video".into()], path: GpuPath::Cdi };
        let json = serde_json::to_string(&wanted).unwrap();
        assert!(json.contains(r#""kind":"devices""#), "{json}");
        assert_eq!(serde_json::from_str::<GpuRequest>(&json).unwrap(), wanted);
        assert_eq!(serde_json::to_string(&GpuSelection::None).unwrap(), r#"{"kind":"none"}"#);
        // A request without capabilities or path, such as an older caller sends, still reads.
        let old: GpuRequest = serde_json::from_str(r#"{"selection":{"kind":"all"}}"#).unwrap();
        assert_eq!(old.selection, GpuSelection::All);
    }

    #[test]
    fn a_container_without_a_gpu_has_nothing_to_attribute() {
        let devices = [device(0)];
        assert_eq!(attribution("a", &devices, &[]), GpuAttribution::NoGpu);
        assert_eq!(attribution("a", &devices, &[assigned("a", GpuSelection::None)]), GpuAttribution::NoGpu);
    }

    #[test]
    fn a_gpu_used_by_one_container_is_exclusive() {
        let devices = [device(0), device(1)];
        let list = [assigned("a", GpuSelection::Devices(vec!["1".into()])), assigned("b", GpuSelection::Devices(vec!["0".into()]))];
        assert_eq!(attribution("a", &devices, &list), GpuAttribution::Devices(vec![GpuDeviceScope { index: 1, scope: GpuScope::Exclusive, others: vec![] }]));
    }

    #[test]
    fn containers_that_both_may_use_a_gpu_share_it() {
        let devices = [device(0), device(1)];
        let list = [assigned("a", GpuSelection::All), assigned("b", GpuSelection::Devices(vec!["GPU-00000001-AAAA".into()]))];
        let GpuAttribution::Devices(scopes) = attribution("a", &devices, &list) else { panic!("a has devices") };
        assert_eq!(scopes[0], GpuDeviceScope { index: 0, scope: GpuScope::Exclusive, others: vec![] });
        assert_eq!(scopes[1], GpuDeviceScope { index: 1, scope: GpuScope::Shared, others: vec!["b-name".into()] });
    }

    #[test]
    fn a_choice_the_engine_made_cannot_be_attributed() {
        let devices = [device(0), device(1)];
        let list = [assigned("a", GpuSelection::Count(1)), assigned("b", GpuSelection::Devices(vec!["0".into()]))];
        assert_eq!(attribution("a", &devices, &list), GpuAttribution::Unknown { count: 1 });
        // Where the choice is unknown for the other container, every GPU may be shared with it.
        let GpuAttribution::Devices(scopes) = attribution("b", &devices, &list) else { panic!("b has devices") };
        assert_eq!(scopes[0].scope, GpuScope::Shared);
        // As many GPUs as the engine has leaves no choice.
        let all = [assigned("a", GpuSelection::Count(2))];
        let GpuAttribution::Devices(scopes) = attribution("a", &devices, &all) else { panic!("a has devices") };
        assert_eq!(scopes.len(), 2);
        // A device id that is none of the GPUs (a MIG slice, say) is unknown too.
        let mig = [assigned("a", GpuSelection::Devices(vec!["MIG-1234".into()]))];
        assert_eq!(attribution("a", &devices, &mig), GpuAttribution::Unknown { count: 0 });
    }

    #[test]
    fn the_users_of_a_gpu_include_containers_that_may_be_on_it() {
        let devices = [device(0), device(1)];
        let list = [
            assigned("a", GpuSelection::Devices(vec!["1".into()])),
            assigned("b", GpuSelection::All),
            assigned("c", GpuSelection::Count(1)),
            assigned("d", GpuSelection::None),
        ];
        assert_eq!(users(0, &devices, &list), vec![("b-name".to_string(), true), ("c-name".to_string(), false)]);
        assert_eq!(users(1, &devices, &list), vec![("a-name".to_string(), true), ("b-name".to_string(), true), ("c-name".to_string(), false)]);
    }

    #[test]
    fn memory_share_handles_a_missing_total() {
        assert_eq!(GpuSample::default().mem_percent(), 0.0);
        assert_eq!(GpuSample { mem_used: 2 << 30, mem_total: 8 << 30, ..Default::default() }.mem_percent(), 25.0);
    }
}
