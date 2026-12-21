# MITRE ATT&CK Mapping Reference

This document details the **8 local MITRE ATT&CK® Enterprise mappings** used by `data/mitre_attack.json`, compares them against the actual detection logic in SENTINEL (`sentinel_sysmon_replay_rules.xml`, `sentinel_ssh_bruteforce_rules.xml`, and `local_rules.xml`), and separates **confirmed detections** from **contextual mappings** and **analyst inference**.

## Design Rules

1. **Dataset-driven only:** `src/soc_automation/enrichment/mitre.py` reads exclusively from `data/mitre_attack.json`.
2. **Evidence over assumption:** A rule receives a technique mapping only when its trigger conditions justify that technique. Generic file or authentication events are not forced into attack classifications.
3. **No fabricated mappings:** Unmapped rule IDs return empty `techniques` and `tactics` lists with `mapping_source: null`.

---

## Validated Rule Mappings (`data/mitre_attack.json`)

| Rule ID | Rule Trigger Logic (SENTINEL) | Technique ID(s) | Tactic(s) | Validation Status & Notes |
|---|---|---|---|---|
| `100110` | Sysmon EID 1: `svchost.exe` spawning `cmd.exe`, `powershell.exe`, or `pwsh.exe` | `T1059.003`, `T1059.001` | Execution | **Confirmed.** Matches Windows Command Shell (`T1059.003`) and PowerShell (`T1059.001`). |
| `100111` | Sysmon EID 1: `cscript.exe` / `wscript.exe` with `ProgramData`, `\Temp\`, `\Users\Public\`, or `memdump` | `T1059.005` | Execution | **Contextual lab mapping.** `cscript`/`wscript` can also execute JScript (`T1059.007`); rule XML does not validate `.vbs` extension. |
| `100112` | Sysmon EID 1: `rundll32.exe` with `comsvcs.dll.*minidump` in `commandLine` | `T1003.001`, `T1218.011` | Credential Access, Defense Evasion | **Confirmed.** Directly matches LSASS Memory dumping via `rundll32.exe` proxy execution. |
| `100120` | Sysmon EID 3: Outbound network connection from `powershell.exe` / `pwsh.exe` | `T1059.001` | Execution | **Confirmed for `T1059.001`.** Inferred `T1105` (*Ingress Tool Transfer*) from the source XML is intentionally **omitted**, because an outbound socket alone does not confirm file transfer. |
| `100130` | Sysmon EID 10: Process access targeting `\lsass.exe` by scripting/LOLBin engines | `T1003.001` | Credential Access | **Confirmed (with caveat).** Rule does not filter Sysmon `grantedAccess` bitmasks, so analyst review must verify dump-capable permissions. |
| `100131` | Sysmon EID 10: `rundll32.exe` with `comsvcs.dll` or `dbgcore.dll` in `callTrace` | `T1003.001`, `T1218.011` | Credential Access, Defense Evasion | **Contextual replay mapping.** XML matches `comsvcs`/`dbgcore` in `callTrace` without explicitly restricting `targetImage` to `lsass.exe`. |
| `100140` | Sysmon EID 11: `rundll32.exe` creating `*.bin` / `*.dmp` in `\Windows\System32\` | `T1003.001` | Credential Access | **Correlated replay mapping.** EID 11 proves file creation by `rundll32.exe` (`T1218.011` context) and depends on EID 10 correlation (`100130`/`100131`) for confirmed LSASS dumping. |
| `100201` | SSHD: 6+ authentication failures within 60s from the same `srcip` | `T1110.001` | Credential Access | **Confirmed.** Threshold correlation supports Brute Force: Password Guessing against SSH. |

---

## Intentionally Unmapped Rules (Preventing False Attribution)

| Rule ID | Why It Is Unmapped in `data/mitre_attack.json` |
|---|---|
| `100002`, `100003`, `100004` | **Generic `/home/` Linux FIM alerts:** `local_rules.xml` fires on any non-noise modification, creation, or deletion in `/home/`. Routine user activity triggers these same rules; treating every `/home/` write as `T1105` (C2) or `T1565.001` (Impact) would be false attribution. Full rule metadata and `"High"` severity still enrich via `data/wazuh_rules.json`. |
| `100200` | **Single SSH authentication failure:** One failed login can be a user typo and does not justify `T1110` (*Brute Force*) without frequency correlation (`100201`). |
| `550`, `553` (`wazuh_rules.json`) | **Legacy upstream Wazuh references:** `data/wazuh_rules.json` preserves upstream `0015-ossec_rules.xml` fields (`T1492`, `T1107`), which are legacy pre-subtechnique ATT&CK IDs not used by `mitre.py` for active MITRE enrichment. |

---

## Verification

- Mapping validation tests reside in `tests/test_mitre.py` (unit validation) and `tests/test_engine.py` (`test_enrich_sentinel_linux_fim_rules_unmapped_mitre`, `test_enrich_validated_sysmon_and_ssh_mitre_mappings`).
