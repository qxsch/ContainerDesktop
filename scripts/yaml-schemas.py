"""Builds the schemas that the YAML editor ships: Docker Compose and Kubernetes.

    python scripts/yaml-schemas.py [--compose FILE] [--kube FILE]

The Compose Specification is copied as published. The Kubernetes OpenAPI document is cut down to the kinds that people write by
hand, with short descriptions, the status left open, and the enumerations that the API documents only in prose.

Sources (both Apache-2.0):
  https://github.com/compose-spec/compose-go/blob/main/schema/compose-spec.json
  https://github.com/kubernetes/kubernetes/blob/release-1.34/api/openapi-spec/swagger.json
"""
import argparse
import json
import re
import urllib.request
from pathlib import Path

COMPOSE_URL = "https://raw.githubusercontent.com/compose-spec/compose-go/main/schema/compose-spec.json"
KUBE_VERSION = "1.34"
KUBE_URL = f"https://raw.githubusercontent.com/kubernetes/kubernetes/release-{KUBE_VERSION}/api/openapi-spec/swagger.json"
OUT = Path(__file__).resolve().parent.parent / "ui" / "src" / "editor" / "schemas"

# (kind, group, version, namespaced)
KINDS = [
    ("Pod", "", "v1", True),
    ("Deployment", "apps", "v1", True),
    ("StatefulSet", "apps", "v1", True),
    ("DaemonSet", "apps", "v1", True),
    ("ReplicaSet", "apps", "v1", True),
    ("Job", "batch", "v1", True),
    ("CronJob", "batch", "v1", True),
    ("Service", "", "v1", True),
    ("Ingress", "networking.k8s.io", "v1", True),
    ("IngressClass", "networking.k8s.io", "v1", False),
    ("NetworkPolicy", "networking.k8s.io", "v1", True),
    ("ConfigMap", "", "v1", True),
    ("Secret", "", "v1", True),
    ("PersistentVolumeClaim", "", "v1", True),
    ("PersistentVolume", "", "v1", False),
    ("StorageClass", "storage.k8s.io", "v1", False),
    ("Namespace", "", "v1", False),
    ("ServiceAccount", "", "v1", True),
    ("ResourceQuota", "", "v1", True),
    ("LimitRange", "", "v1", True),
    ("Role", "rbac.authorization.k8s.io", "v1", True),
    ("ClusterRole", "rbac.authorization.k8s.io", "v1", False),
    ("RoleBinding", "rbac.authorization.k8s.io", "v1", True),
    ("ClusterRoleBinding", "rbac.authorization.k8s.io", "v1", False),
    ("HorizontalPodAutoscaler", "autoscaling", "v2", True),
    ("PodDisruptionBudget", "policy", "v1", True),
    ("PriorityClass", "scheduling.k8s.io", "v1", False),
    ("Endpoints", "", "v1", True),
]

# What the API documents only in prose ("One of Always, Never, IfNotPresent"), as `Definition.field`.
ENUMS = {
    "Container.imagePullPolicy": ["Always", "IfNotPresent", "Never"],
    "Container.terminationMessagePolicy": ["File", "FallbackToLogsOnError"],
    "ContainerPort.protocol": ["TCP", "UDP", "SCTP"],
    "ServicePort.protocol": ["TCP", "UDP", "SCTP"],
    "PodSpec.restartPolicy": ["Always", "OnFailure", "Never"],
    "PodSpec.dnsPolicy": ["ClusterFirstWithHostNet", "ClusterFirst", "Default", "None"],
    "PodSpec.preemptionPolicy": ["PreemptLowerPriority", "Never"],
    "ServiceSpec.type": ["ClusterIP", "NodePort", "LoadBalancer", "ExternalName"],
    "ServiceSpec.sessionAffinity": ["None", "ClientIP"],
    "ServiceSpec.externalTrafficPolicy": ["Cluster", "Local"],
    "ServiceSpec.internalTrafficPolicy": ["Cluster", "Local"],
    "ServiceSpec.ipFamilyPolicy": ["SingleStack", "PreferDualStack", "RequireDualStack"],
    "DeploymentStrategy.type": ["Recreate", "RollingUpdate"],
    "StatefulSetUpdateStrategy.type": ["RollingUpdate", "OnDelete"],
    "DaemonSetUpdateStrategy.type": ["RollingUpdate", "OnDelete"],
    "StatefulSetSpec.podManagementPolicy": ["OrderedReady", "Parallel"],
    "JobSpec.completionMode": ["NonIndexed", "Indexed"],
    "CronJobSpec.concurrencyPolicy": ["Allow", "Forbid", "Replace"],
    "PersistentVolumeClaimSpec.volumeMode": ["Filesystem", "Block"],
    "PersistentVolumeSpec.volumeMode": ["Filesystem", "Block"],
    "PersistentVolumeSpec.persistentVolumeReclaimPolicy": ["Retain", "Delete", "Recycle"],
    "StorageClass.reclaimPolicy": ["Delete", "Retain"],
    "StorageClass.volumeBindingMode": ["Immediate", "WaitForFirstConsumer"],
    "HTTPIngressPath.pathType": ["Exact", "Prefix", "ImplementationSpecific"],
    "NetworkPolicySpec.policyTypes": ["Ingress", "Egress"],
    "HTTPGetAction.scheme": ["HTTP", "HTTPS"],
    "Toleration.operator": ["Exists", "Equal"],
    "Toleration.effect": ["NoSchedule", "PreferNoSchedule", "NoExecute"],
    "NodeSelectorRequirement.operator": ["In", "NotIn", "Exists", "DoesNotExist", "Gt", "Lt"],
    "LabelSelectorRequirement.operator": ["In", "NotIn", "Exists", "DoesNotExist"],
    "MetricSpec.type": ["Resource", "Pods", "Object", "External", "ContainerResource"],
    "MetricTarget.type": ["Utilization", "Value", "AverageValue"],
    "Subject.kind": ["User", "Group", "ServiceAccount"],
    "RoleRef.kind": ["Role", "ClusterRole"],
    "HostPathVolumeSource.type": ["", "DirectoryOrCreate", "Directory", "FileOrCreate", "File", "Socket", "CharDevice", "BlockDevice"],
    "PodSecurityContext.fsGroupChangePolicy": ["OnRootMismatch", "Always"],
    "SeccompProfile.type": ["RuntimeDefault", "Localhost", "Unconfined"],
    "TopologySpreadConstraint.whenUnsatisfiable": ["DoNotSchedule", "ScheduleAnyway"],
    "PodFailurePolicyRule.action": ["FailJob", "Ignore", "Count", "FailIndex"],
}
ACCESS_MODES = ["ReadWriteOnce", "ReadOnlyMany", "ReadWriteMany", "ReadWriteOncePod"]

# Required by the API server although the OpenAPI document leaves them optional (a controller may fill them in).
EXTRA_REQUIRED = {
    "Container": ["image"],
    **{kind: ["spec"] for kind in (
        "Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Service",
        "PersistentVolumeClaim", "HorizontalPodAutoscaler",
    )},
}

# Words to suggest for Compose values that the specification leaves open, as (definition, path of keys, words).
COMPOSE_VALUES = [
    ("service", ["restart"], ["no", "always", "on-failure", "unless-stopped"]),
    ("container_spec", ["pull_policy"], ["always", "never", "missing", "build", "refresh", "daily", "weekly"]),
    ("container_spec", ["platform"], ["linux/amd64", "linux/arm64", "linux/arm/v7"]),
    ("container_spec", ["network_mode"], ["bridge", "host", "none"]),
    ("container_spec", ["logging", "driver"], ["json-file", "local", "syslog", "journald", "gelf", "fluentd", "awslogs", "splunk", "none"]),
    ("container_spec", ["isolation"], ["default", "process", "hyperv"]),
    ("container_spec", ["cgroup"], ["host", "private"]),
    ("container_spec", ["ipc"], ["shareable", "host"]),
    ("container_spec", ["pid"], ["host"]),
    ("workload_spec", ["ports", "protocol"], ["tcp", "udp"]),
    ("workload_spec", ["ports", "mode"], ["host", "ingress"]),
    ("deployment", ["mode"], ["replicated", "global"]),
    ("deployment", ["endpoint_mode"], ["vip", "dnsrr"]),
]

SPECIAL = {
    "io.k8s.apimachinery.pkg.api.resource.Quantity": {"type": ["string", "number"]},
    "io.k8s.apimachinery.pkg.util.intstr.IntOrString": {"type": ["integer", "string"]},
    "io.k8s.apimachinery.pkg.apis.meta.v1.Time": {"type": "string"},
    "io.k8s.apimachinery.pkg.apis.meta.v1.MicroTime": {"type": "string"},
    "io.k8s.apimachinery.pkg.apis.meta.v1.Duration": {"type": "string"},
    "io.k8s.apimachinery.pkg.runtime.RawExtension": {},
    "io.k8s.apimachinery.pkg.apis.meta.v1.FieldsV1": {},
    "io.k8s.apiextensions-apiserver.pkg.apis.apiextensions.v1.JSON": {},
}
# Left open: the server writes them, and the editor shows the live object as it is.
OPEN_FIELDS = {"status", "managedFields"}


def short_name(full):
    parts = full.split(".")
    return ".".join(parts[-3:]) if len(parts) > 3 else full


def sentence(text, limit=170):
    text = re.sub(r"\s+", " ", text or "").strip()
    text = re.sub(r"\s*More info:.*$", "", text)
    parts = re.split(r"(?<=[.!?])\s+", text)
    out = parts[0] if parts else ""
    if len(out) < 60 and len(parts) > 1:
        out = out + " " + parts[1]
    if len(out) > limit:
        out = out[: limit - 1].rsplit(" ", 1)[0] + "…"
    return out


class Kube:
    def __init__(self, swagger):
        self.defs = swagger["definitions"]
        self.out = {}

    def ref(self, target):
        full = target.rsplit("/", 1)[-1]
        if full in SPECIAL:
            return dict(SPECIAL[full])
        name = short_name(full)
        if name not in self.out:
            self.out[name] = None
            self.out[name] = self.convert_def(name, self.defs[full])
        return {"$ref": "#/$defs/" + name}

    def convert_def(self, name, schema):
        base = name.rsplit(".", 1)[-1]
        out = {}
        if schema.get("description"):
            out["description"] = sentence(schema["description"])
        if schema.get("type") == "object" or "properties" in schema:
            out["type"] = "object"
        elif "type" in schema:
            out["type"] = schema["type"]
        props = {}
        for field, sub in schema.get("properties", {}).items():
            props[field] = self.convert_field(base, field, sub)
        if props:
            out["properties"] = props
        if schema.get("required"):
            out["required"] = list(schema["required"])
        extra = [name for name in EXTRA_REQUIRED.get(base, []) if name not in out.get("required", [])]
        if extra and "properties" in out:
            out["required"] = out.get("required", []) + extra
        if isinstance(schema.get("additionalProperties"), dict):
            out["additionalProperties"] = self.convert(schema["additionalProperties"])
        if "items" in schema:
            out["items"] = self.convert(schema["items"])
        return out

    def convert(self, schema):
        if "$ref" in schema:
            return self.ref(schema["$ref"])
        out = {}
        if schema.get("description"):
            out["description"] = sentence(schema["description"])
        t = schema.get("type")
        if t:
            out["type"] = t
        if "items" in schema:
            out["items"] = self.convert(schema["items"])
        if isinstance(schema.get("additionalProperties"), dict):
            out["additionalProperties"] = self.convert(schema["additionalProperties"])
        if "properties" in schema:
            out["properties"] = {k: self.convert(v) for k, v in schema["properties"].items()}
        return out

    def convert_field(self, base, field, sub):
        if field in OPEN_FIELDS:
            return {"description": sentence(sub.get("description")), "type": "array" if field == "managedFields" else "object"}
        converted = self.convert(sub)
        if "$ref" in sub and sub.get("description"):
            converted["description"] = sentence(sub["description"])
        key = f"{base}.{field}"
        values = ENUMS.get(key)
        if values:
            target = converted.get("items") if converted.get("type") == "array" else converted
            if target is not None and "$ref" not in target:
                target["enum"] = values
        if field == "accessModes":
            converted.setdefault("items", {})["enum"] = ACCESS_MODES
        return converted


def build_kube(path):
    if path:
        swagger = json.loads(Path(path).read_text(encoding="utf-8"))
    else:
        swagger = json.load(urllib.request.urlopen(KUBE_URL))
    kube = Kube(swagger)
    # A list, so that the kinds keep the order above: the ones that people write most come first.
    kinds = []
    for kind, group, version, namespaced in KINDS:
        wanted = [{"group": group, "kind": kind, "version": version}]
        full = next(
            n for n, s in kube.defs.items() if s.get("x-kubernetes-group-version-kind") == wanted
        )
        ref = kube.ref("#/definitions/" + full)["$ref"].rsplit("/", 1)[-1]
        kinds.append({"kind": kind, "apiVersion": f"{group}/{version}" if group else version, "namespaced": namespaced, "def": ref})
    document = {"source": f"Kubernetes {KUBE_VERSION} OpenAPI (Apache-2.0)", "kinds": kinds, "$defs": kube.out}
    return json.dumps(document, ensure_ascii=False, separators=(",", ":"), sort_keys=False)


def property_of(schema, name):
    """A property of an object schema, found through arrays and through the alternative forms of a value."""
    if not isinstance(schema, dict):
        return None
    found = schema.get("properties", {}).get(name)
    if found is not None:
        return found
    for sub in [schema.get("items")] + schema.get("oneOf", []) + schema.get("anyOf", []):
        found = property_of(sub, name)
        if found is not None:
            return found
    return None


def build_compose(path):
    if path:
        text = Path(path).read_text(encoding="utf-8")
    else:
        text = urllib.request.urlopen(COMPOSE_URL).read().decode("utf-8")
    spec = json.loads(text)
    for definition, keys, words in COMPOSE_VALUES:
        target = spec["$defs"][definition]
        for key in keys:
            target = property_of(target, key)
            if target is None:
                raise SystemExit(f"compose-spec has no {definition}.{'.'.join(keys)}")
        target["x-values"] = words
    return json.dumps(spec, ensure_ascii=False, separators=(",", ":"))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compose", help="a local copy of compose-spec.json")
    parser.add_argument("--kube", help="a local copy of swagger.json")
    parser.add_argument("--only", choices=["compose", "kube"])
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    if args.only != "kube":
        (OUT / "compose.json").write_text(build_compose(args.compose), encoding="utf-8")
    if args.only != "compose":
        (OUT / "kube.json").write_text(build_kube(args.kube), encoding="utf-8")
    for name in ("compose.json", "kube.json"):
        if (OUT / name).exists():
            print(name, (OUT / name).stat().st_size)


if __name__ == "__main__":
    main()
