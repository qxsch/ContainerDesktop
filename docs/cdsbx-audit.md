# cdsbx network audit and learning

For a **named** sandbox, add `auditLog: true` to a [hybrid policy](cdsbx-firewall.md). For example, save this as `network.yaml`:

```yaml
version: 1
network:
  mode: hybrid
  default: deny
  auditLog: true
  rules:
    - name: downloads
      action: allow
      protocol: https
      domains: [packages.example.org]
```

Review `cdsbx network validate .\network.yaml`, then apply the reviewed policy to a stopped sandbox with `cdsbx network apply NAME .\network.yaml` and start it. **`auditLog` does not relax enforcement.** It defaults to `false`. An ephemeral `run` cannot enable it.

## What to collect

The sandbox directory retains its usual `network.log` and `network.log.1` (4 MiB rotation). The additional `network.audit.jsonl` is UTF-8, one compact [OCSF 1.4 Network Activity](https://schema.ocsf.io/1.4.0/classes/network_activity) event per LF-terminated line. Ingest the file **or** the Windows mirror; deduplicate on `unmapped.hash` if using both.

| JSON fields | Meaning |
| --- | --- |
| `class_uid`, `category_uid`, `type_uid`, `time` | Network Activity (4001), Network (4), event type, Unix milliseconds |
| `metadata.sequence`, `src_endpoint.name`, `unmapped.profile` | One-based journal order, sandbox, profile |
| `firewall_rule.name`, `unmapped.verdict`, `unmapped.approval_hash` | Deciding rule when known, broker event, policy approval SHA-256 at gateway startup |
| `dst_endpoint.hostname`, `.port`, `.ip`, `app_name` | Requested host, port, selected address and protocol when available |
| `unmapped.sni`, `unmapped.resolved` | Observed SNI and resolved addresses. If more than 512 addresses are returned, `unmapped.resolved_count` gives the original count. |
| `traffic.bytes_in`, `traffic.bytes_out`, `duration` | Broker counters into and out of the sandbox, duration in milliseconds, when reported |
| `message` | Host-generated policy application summary. Above 12 KiB, the journal includes a prefix and `unmapped.summary_hash` (SHA-256 of the complete summary); see the original in `network.log`. |

`allow`, `close`, `revoke`, `error` and `deny` map to Open, Close, Reset, Fail and Refuse. `dns`, `apply` and `would-deny` use Other, **not** additional successful connections. The `security_control` profile's `action_id` distinguishes allowed (1), denied (2) and observed (3) activity. For DNS denials `status_code` is `NXDOMAIN`. A broker event is not proof of remote delivery. Only events the gateway records are exported: `logging.allowed: false` suppresses `allow` and `close`; `logging.denied: false` suppresses `deny`. OpenVMM supplies **no per-connection or packet events** for native rules; only the applied policy summary is available.

The SIEM record excludes request paths, query strings, headers, payloads and request error text. The local broker log can contain query-free HTTP paths and diagnostics. Keep secrets out of paths, names and labels. Treat both logs as sensitive: hostnames, SNI and addresses can identify private resources or carry guest-controlled data.

### Optional Windows source

On Windows the gateway also submits each committed line as a single insertion string to the classic Event Log (source `cdsbx`, ID `4001`, Information). It does not install a source or change machine configuration. Windows normally routes unregistered sources to **Application**. An administrator who wants to register the source explicitly can run this once in **elevated Windows PowerShell**, if the name is not already in use:

```powershell
New-EventLog -LogName Application -Source cdsbx
```

Collect the first `EventData/Data` value, not the localized event description. Without a matching message resource, Event Viewer can report that the description is unavailable. For example:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='cdsbx'; Id=4001} |
  ForEach-Object { $_.Properties[0].Value | ConvertFrom-Json }
```

Event Log delivery is best effort. A Windows reporting error does not invalidate the JSON Lines journal.

### macOS unified log

On macOS the gateway submits each committed line to the unified log, from the process `cdsbx` or `containerdesktop`. macOS cuts messages at about 1000 bytes, so a longer line arrives in parts that start with `[number/parts id] `; the `id` is the start of the line's `hash`. Join the parts of one `id` in order to get the line back.

```sh
log show --last 1h --style ndjson --predicate 'process IN {"cdsbx", "containerdesktop"} AND (eventMessage BEGINSWITH "{" OR eventMessage BEGINSWITH "[")'
```

Delivery is best effort here too.

## Integrity and retention

Run `cdsbx network verify NAME` or call `Host::verify_network_audit(name)`.

`unmapped.previous_hash` starts with 64 zeroes and then contains the preceding record's `unmapped.hash`. The hash is lowercase hexadecimal SHA-256 of the compact UTF-8 JSON object with all object keys sorted, **including** `previous_hash` but **excluding** `unmapped.hash` and the final LF. Do not reformat the file. Verification checks the complete chain, sequence, canonical bytes and final newline, and returns the record count. A missing journal is an error. If a writer was active, repeat verification after stopping the sandbox.

Startup verifies the existing journal before appending and refuses to extend a corrupt chain. A write failure stops audit output for that gateway and reports an error to stderr; ordinary logging and enforcement continue. Monitor storage and collection gaps. The journal is not rotated: archive it before removing a sandbox, and only move it while stopped. A new file starts a new chain.

**This is not a signature.** A local writer could replace the file, recompute the chain, or remove a complete suffix without detection by local verification alone. Forward events promptly to independent, access-controlled storage and compare retained sequence numbers and hashes.

## Learn without applying grants

`enforce: audit` is a separate, **permission-widening** hybrid setting. It permits otherwise unmatched public HTTPS/443 and HTTP/80 through the broker and logs `would-deny` observations. Use it only for a controlled learning run, then return to `enforce: enforce`. It does not require `auditLog: true`. Run `cdsbx network learn NAME` to print a YAML proposal or call `Host::network_learn(name)`.

The proposal uses complete `would-deny` records still in `network.log.1` and `network.log`, potentially across runs. It is a default-deny `brokered` network object, **not** a replacement for an existing hybrid policy. HTTPS rules name an exact host and port; HTTP rules also require the exact method and path. Invalid records, wildcard paths, literal IPs, protected destinations and ordinary denials do not create grants. Empty input yields `mode: none`. More than 256 distinct rules causes an error rather than broader matching.

The ordinary logs are not authenticated. A guest can deliberately generate observations; a suggested host can later resolve elsewhere. Review each rule and merge only necessary entries into the original policy, retaining existing denies, address restrictions, inspection and other controls. Learning never applies the proposal.
