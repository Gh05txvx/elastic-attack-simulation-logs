#!/usr/bin/env python3
"""
ad_log_generator_csv.py

===========================================================================
SUPERSEDED -- kept for reference only
===========================================================================
This script has been replaced by ad_log_generator.py, which emits documents
shaped like real Winlogbeat output and lets the OFFICIAL Elastic
"system" integration pipeline parse them.

This CSV version depends on a hand-written ingest pipeline named
"ad-csv-pipeline". deploy_elastic_assets.py NO LONGER creates that pipeline,
so --push here will not parse anything unless you recreate the pipeline
yourself with target_fields matching the column order documented below.

Two things this format gets wrong, and why the replacement exists:
  - The column names, their order and their ECS mapping were all invented.
  - The event_action labels below ("logon-success", "process-creation",
    "member-added-to-security-group") exist neither in Windows nor in ECS.
    The official Elastic pipeline produces logged-in / created-process /
    added-member-to-group instead.

===========================================================================
WHAT IT DOES
===========================================================================
Generates SYNTHETIC Windows Security Event Log records (on-prem AD) and pushes
them straight to Elasticsearch through the Bulk API (the lab has no Windows
host for a native Elastic Agent integration).

FIELD SOURCES -- IMPORTANT:
The EventData field names per Event ID come from the OFFICIAL Microsoft Learn
Security Auditing documentation (not from guesswork):
  4624 - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624
  4625 - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625
  4634 - Microsoft Learn (Logoff)
  4672 - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672
  4688 - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688
  4728 - Member added to security-enabled GLOBAL group (used for "Domain
         Admins" -- that is a global group, NOT a local group / 4732 as an
         earlier version incorrectly had it)

The winlog.event_data.* naming convention (Microsoft PascalCase kept exactly as
is, unchanged) and the renames to common ECS fields (TargetUserName->user.name,
IpAddress->source.ip, etc.) were confirmed from the official Winlogbeat
documentation and real Elastic Beats examples:
  https://www.elastic.co/docs/reference/beats/winlogbeat/exported-fields-security
  https://github.com/elastic/beats/issues/14038

Fields that were used PREVIOUSLY but turned out to be WRONG/INVENTED, and were
corrected in this version:
  - `target_group` (a column name I invented) -> the real field for the group
    name in Events 4728/4732 is actually "TargetUserName" (the same field is
    also used for the logon account name in other events -- the meaning differs
    per Event ID, which is genuine Microsoft convention, not a naming mistake).
  - The "added to Domain Admins" scenario previously used Event 4732 (local
    group) -- that was WRONG. Domain Admins is a GLOBAL group, so the correct
    event is 4728.
  - `event_action` ("logon-success" and friends) and `severity` REMAIN custom
    (they are not genuine Windows fields) -- they are just the ECS
    event.action / event.severity labels any integration commonly uses for
    categorisation, and are NOT claimed to be raw fields from the Windows Event
    Log itself.

THE CSV IS WRITTEN WITHOUT A HEADER (positional columns). Column order (MUST
MATCH the target_fields of the ad-csv-pipeline ingest pipeline):

  1.  timestamp             ISO8601 UTC
  2.  event_code            4624 / 4625 / 4634 / 4672 / 4688 / 4728
  3.  event_action          categorisation label (NOT a genuine Windows field)
  4.  event_outcome         success | failure
  5.  computer              the <System><Computer> field -- real, present in every event
  6.  subject_user_name     SubjectUserName (real, Microsoft Learn)
  7.  subject_domain_name   SubjectDomainName (real)
  8.  target_user_name      TargetUserName (real) -- the logon account (4624/4625/4634)
                            OR the group name (4728, the same field reused)
  9.  target_domain_name    TargetDomainName (real)
 10.  ip_address            IpAddress (real, 4624/4625 only)
 11.  workstation_name      WorkstationName (real, 4624/4625 only)
 12.  logon_type            LogonType (real, numeric: 2, 3, 10, ...)
 13.  new_process_name      NewProcessName (real, 4688 only)
 14.  command_line          CommandLine (real, 4688 only, requires the GPO
                            "Include command line in process creation events")
 15.  parent_process_name   ParentProcessName (real, Win10+, 4688 only)
 16.  privilege_list        PrivilegeList (real, 4672 only, space-separated,
                            e.g. "SeDebugPrivilege SeBackupPrivilege")
 17.  member_name           MemberName (real, 4728 only, Distinguished Name
                            format: "CN=user,CN=Users,DC=domain,DC=local")
 18.  sim_tag               simulation marker (not a Windows field)
 19.  lab_tag               static tag (not a Windows field)

SIMULATION MARKERS: sim_tag is unique per run, lab_tag is the static "SECLAB".
They exist purely so simulated data can be filtered in Discover, and are NOT
claimed to be official fields.

Usage:
  python3 ad_log_generator_csv.py --out ad_events.csv --days-back 5
  python3 ad_log_generator_csv.py --push --days-back 5 \
      --es-host https://elasticsearch.lab.example:9200 --es-api-key <base64_api_key> \
      --index logs-ad.security_csv-seclab --pipeline ad-csv-pipeline --no-verify-tls
"""

import argparse
import base64
import csv
import io
import json
import random
import ssl
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

# One CSV record: every column is written as a string.
Row = list[str]

SIM_RUN_ID = uuid.uuid4().hex[:8]
SIM_TAG = f"ATTACKSIM-{SIM_RUN_ID}"
LAB_TAG = "SECLAB"

DOMAIN = "corp.example"
DC_HOST = "DC01"
TARGET_WEB_HOST = "web-prod-01"

NORMAL_USERS = ["j.smith", "m.jones", "r.brown", "k.taylor", "helpdesk", "l.wilson", "svc-backup"]
NORMAL_HOSTS = ["WS-FIN-01", "WS-FIN-02", "WS-HR-05", "WS-IT-03", "LAPTOP-0231", DC_HOST]
INTERNAL_IPS = [f"10.10.{random.randint(1,30)}.{n}" for n in range(10, 80)]

ATTACKER_PIVOT_IP = "10.10.20.15"  # assumption: the attacker pivots from an already-owned web server
USERNAMES_SPRAY = ["admin", "svc-backup", "helpdesk", "administrator"]
VALID_USER = "j.smith"

# REAL-style command lines (not claimed to come from an actual incident, but the
# command line format follows the usual cmd.exe/powershell.exe convention seen
# in living-off-the-land activity -- consistent with the documented CommandLine
# field of event 4688).
CMD_INJECTION_POST_EXPLOIT = [
    "cmd.exe /c whoami /priv",
    "cmd.exe /c net user hacker P@ssw0rd123 /add",
    "powershell.exe -NoProfile -Command Get-Process",
]

# REAL PrivilegeList (this privilege list is taken verbatim from the official
# Microsoft Q&A example for Event 4672 -- see the module docstring)
PRIVILEGE_LIST_ADMIN = (
    "SeAssignPrimaryTokenPrivilege SeTcbPrivilege SeSecurityPrivilege "
    "SeTakeOwnershipPrivilege SeLoadDriverPrivilege SeBackupPrivilege "
    "SeRestorePrivilege SeDebugPrivilege SeAuditPrivilege "
    "SeSystemEnvironmentPrivilege SeImpersonatePrivilege"
)

ROW_HEADER_COMMENT = (
    "# timestamp,event_code,event_action,event_outcome,computer,subject_user_name,"
    "subject_domain_name,target_user_name,target_domain_name,ip_address,"
    "workstation_name,logon_type,new_process_name,command_line,parent_process_name,"
    "privilege_list,member_name,sim_tag,lab_tag"
)


def iso(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def row(ts: datetime, event_code: str, action: str, outcome: str, computer: str,
        subject_user: str = "", subject_domain: str = "",
        target_user: str = "", target_domain: str = "", ip_address: str = "",
        workstation: str = "", logon_type: str = "",
        new_process_name: str = "", command_line: str = "",
        parent_process_name: str = "", privilege_list: str = "",
        member_name: str = "") -> Row:
    return [
        iso(ts), event_code, action, outcome, computer,
        subject_user, subject_domain, target_user, target_domain,
        ip_address, workstation, logon_type,
        new_process_name, command_line, parent_process_name,
        privilege_list, member_name,
        SIM_TAG, LAB_TAG,
    ]


def hourly_weight(hour: int) -> float:
    if 8 <= hour <= 18:
        return 1.0
    if 19 <= hour <= 22 or 6 <= hour < 8:
        return 0.3
    return 0.05


def spread_over_day(day_start: datetime, target_count: int) -> list[datetime]:
    """Produce exactly `target_count` timestamps across one day, with each hour
    drawn from the diurnal weights.

    Weighted sampling is used deliberately instead of dividing the count across
    the hours and rounding. With rounding, the per-hour share of a small daily
    count rounds down to zero in every single hour, so NO events at all were
    produced: at target_count=5 the largest share is 5 * (1.0/13.15) = 0.38,
    which rounds to 0. That made --normal-per-day silently useless below about
    20 events per day.
    """
    if target_count <= 0:
        return []
    weights = [hourly_weight(h) for h in range(24)]
    hours = random.choices(range(24), weights=weights, k=target_count)
    out = [day_start + timedelta(hours=h,
                                 minutes=random.randint(0, 59),
                                 seconds=random.randint(0, 59))
           for h in hours]
    out.sort()
    return out


def generate_normal_day(day_start: datetime, target_count: int) -> list[Row]:
    """Baseline: mostly successful logons (4624), the occasional logoff (4634),
    and a FEW single logon failures (4625) from legitimate users (not brute
    force). That failure noise matters for ML: without it, the only failure
    events in the whole dataset come from the attack chain and the model has no
    baseline to compare against."""
    rows: list[Row] = []
    for ts in spread_over_day(day_start, target_count):
        user = random.choice(NORMAL_USERS)
        host = random.choice(NORMAL_HOSTS)
        src = random.choice(INTERNAL_IPS)
        logon_type = random.choice(["3", "2", "10"])  # 3=Network, 2=Interactive, 10=RemoteInteractive(RDP)

        rows.append(row(
            ts, "4624", "logon-success", "success", DC_HOST,
            target_user=user, target_domain=DOMAIN,
            ip_address=src, workstation=host, logon_type=logon_type,
        ))

        if random.random() < 0.15:
            ts2 = ts + timedelta(minutes=random.randint(5, 120))
            rows.append(row(
                ts2, "4634", "logoff", "success", DC_HOST,
                target_user=user, target_domain=DOMAIN, logon_type=logon_type,
            ))

        if random.random() < 0.03:
            ts3 = ts + timedelta(minutes=random.randint(1, 10))
            rows.append(row(
                ts3, "4625", "logon-failure", "failure", DC_HOST,
                target_user=user, target_domain=DOMAIN,
                ip_address=src, workstation=host, logon_type=logon_type,
            ))
    return rows


def generate_attack_chain(base_ts: datetime, failed_attempts: int,
                          target_user: str | None = None) -> list[Row]:
    target_user = target_user or VALID_USER
    rows: list[Row] = []
    t = base_ts

    # Stage: Credential Access (T1110) -- brute force (many 4625) then one success (4624)
    for _ in range(failed_attempts):
        t += timedelta(seconds=random.randint(2, 8))
        user = random.choice(USERNAMES_SPRAY)
        rows.append(row(
            t, "4625", "logon-failure", "failure", DC_HOST,
            target_user=user, target_domain=DOMAIN,
            ip_address=ATTACKER_PIVOT_IP, logon_type="3",
        ))
    t += timedelta(seconds=random.randint(5, 15))
    rows.append(row(
        t, "4624", "logon-success", "success", DC_HOST,
        target_user=target_user, target_domain=DOMAIN,
        ip_address=ATTACKER_PIVOT_IP, logon_type="3",
    ))

    # Stage: Execution (T1059) -- suspicious processes appear on the victim host (4688)
    for cmd in CMD_INJECTION_POST_EXPLOIT:
        t += timedelta(seconds=random.randint(5, 25))
        marker_cmd = f"REM {SIM_TAG} & {cmd}"
        new_process = cmd.split(" ", 1)[0]  # cmd.exe / powershell.exe
        rows.append(row(
            t, "4688", "process-creation", "success", TARGET_WEB_HOST,
            subject_user=target_user, subject_domain=DOMAIN,
            new_process_name=f"C:\\Windows\\System32\\{new_process}",
            command_line=marker_cmd,
            parent_process_name="C:\\Windows\\System32\\inetsrv\\w3wp.exe",
        ))

    # Stage: Privilege Escalation (T1078) -- 4672, real PrivilegeList from the documentation
    t += timedelta(seconds=random.randint(10, 30))
    rows.append(row(
        t, "4672", "special-privileges-assigned", "success", DC_HOST,
        subject_user=target_user, subject_domain=DOMAIN,
        privilege_list=PRIVILEGE_LIST_ADMIN,
    ))

    # Stage: Persistence (T1098/T1136) -- 4728, "Domain Admins" is a GLOBAL group
    # (not 4732/local group as an earlier version incorrectly had it)
    t += timedelta(seconds=random.randint(5, 15))
    rows.append(row(
        t, "4728", "member-added-to-security-group", "success", DC_HOST,
        subject_user="administrator", subject_domain=DOMAIN,
        target_user="Domain Admins", target_domain=DOMAIN,
        member_name=f"CN={target_user},CN=Users,DC=corp,DC=example",
    ))

    return rows


def row_to_csv_line(r: Row) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(r)
    return buf.getvalue().strip("\r\n")


def push_to_elasticsearch(rows: list[Row], index_name: str, pipeline_id: str,
                           es_host: str, es_api_key: str | None = None,
                           es_user: str | None = None, es_pass: str | None = None,
                           verify_tls: bool = True, batch_size: int = 1000) -> None:
    ndjson_lines: list[str] = []
    for r in rows:
        meta: dict[str, Any] = {"create": {"_index": index_name, "pipeline": pipeline_id}}
        ndjson_lines.append(json.dumps(meta))
        ndjson_lines.append(json.dumps({"message": row_to_csv_line(r)}, ensure_ascii=False))

    url = es_host.rstrip("/") + "/_bulk"
    headers: dict[str, str] = {"Content-Type": "application/x-ndjson"}
    if es_api_key:
        headers["Authorization"] = f"ApiKey {es_api_key}"
    elif es_user and es_pass:
        token = base64.b64encode(f"{es_user}:{es_pass}".encode()).decode()
        headers["Authorization"] = f"Basic {token}"

    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    total_sent = 0
    total_errors = 0
    for i in range(0, len(rows), batch_size):
        batch_lines = ndjson_lines[i * 2: (i + batch_size) * 2]
        body = ("\n".join(batch_lines) + "\n").encode("utf-8")
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, context=ctx) as resp:
            result = json.loads(resp.read().decode())
            batch_n = len(batch_lines) // 2
            total_sent += batch_n
            if result.get("errors"):
                for item in result.get("items", []):
                    idx_result = item.get("create", item.get("index", {}))
                    if idx_result.get("error"):
                        total_errors += 1
                        if total_errors <= 5:
                            print("    ERROR:", idx_result["error"])
            print(f"    -> batch {i // batch_size + 1}: {batch_n} docs sent to {index_name}")

    print(f"[+] Push complete: {total_sent} docs sent to {index_name}, {total_errors} error(s)"
          f"{' (first 5 shown above)' if total_errors else ''}")


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Synthetic Windows Security Event Log (on-prem AD) generator "
                    "-- SUPERSEDED by ad_log_generator.py, see the module docstring")
    ap.add_argument("--out", default="ad_events.csv",
                    help="Output CSV path (still written as an archive even when --push is used)")
    ap.add_argument("--skip-file", action="store_true", help="Do not write a local CSV file at all")
    ap.add_argument("--days-back", type=int, default=5,
                    help="Days of normal traffic history to generate (ML baseline)")
    ap.add_argument("--normal-per-day", type=int, default=150, help="Normal events per day")
    ap.add_argument("--failed-attempts", type=int, default=6,
                    help="Number of failed logon attempts in the attack chain")
    ap.add_argument("--attack-minutes-ago", type=int, default=3,
                     help="How many minutes before 'now' the attack chain is placed "
                          "(default 3 -- inside the rule window 'from: now-10m').")
    ap.add_argument("--attack-instances", type=int, default=1,
                     help="Number of attack chains to generate. Each instance targets a different user.")
    ap.add_argument("--attack-spread", choices=["recent", "scattered"], default="recent",
                     help="'recent': instances close to 'now' (inside the rule window). "
                          "'scattered': spread randomly across --days-back (richer ML baseline, "
                          "but does NOT trigger rules).")
    ap.add_argument("--skip-normal", action="store_true")
    ap.add_argument("--skip-attack", action="store_true")
    ap.add_argument("--include-header-comment", action="store_true",
                     help="Insert a '#...' comment line as the first line of the CSV "
                          "(do NOT enable this when using --push)")
    ap.add_argument("--seed", type=int, default=None)

    ap.add_argument("--push", action="store_true")
    ap.add_argument("--es-host")
    ap.add_argument("--es-api-key")
    ap.add_argument("--es-user")
    ap.add_argument("--es-pass")
    ap.add_argument("--index", default="logs-ad.security_csv-seclab")
    ap.add_argument("--pipeline", default="ad-csv-pipeline")
    ap.add_argument("--no-verify-tls", action="store_true")
    ap.add_argument("--batch-size", type=int, default=1000)

    args = ap.parse_args()
    if args.seed is not None:
        random.seed(args.seed)

    now = datetime.now(timezone.utc)
    all_rows: list[Row] = []

    if not args.skip_normal:
        for d in range(args.days_back, 0, -1):
            day_start = (now - timedelta(days=d)).replace(hour=0, minute=0, second=0, microsecond=0)
            all_rows += generate_normal_day(day_start, args.normal_per_day)
        print(f"[i] Normal traffic: {len(all_rows)} rows over the last {args.days_back} day(s)")

    if not args.skip_attack:
        attack_rows: list[Row] = []
        for i in range(args.attack_instances):
            target_user = random.choice(NORMAL_USERS)
            if args.attack_spread == "scattered" and args.days_back > 0:
                random_day_offset = random.uniform(0.5, args.days_back)
                attack_start = now - timedelta(days=random_day_offset)
            else:
                attack_start = now - timedelta(minutes=args.attack_minutes_ago) - timedelta(minutes=i * 4)
            chain = generate_attack_chain(attack_start, args.failed_attempts, target_user=target_user)
            attack_rows += chain
        print(f"[i] Attack chain: {len(attack_rows)} rows from {args.attack_instances} instance(s) ({args.attack_spread})")
        all_rows += attack_rows

    all_rows.sort(key=lambda r: r[0])
    print(f"[i] Total: {len(all_rows)} rows | {SIM_TAG}")

    if not args.skip_file:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", newline="", encoding="utf-8") as f:
            if args.include_header_comment:
                f.write(ROW_HEADER_COMMENT + "\n")
            writer = csv.writer(f)
            for r in all_rows:
                writer.writerow(r)
        print(f"[+] Wrote {len(all_rows)} rows to {out_path} (local archive)")

    if args.push:
        if not args.es_host:
            raise SystemExit("--push requires --es-host")
        print(f"[i] Pushing to Elasticsearch: {args.es_host} | index={args.index} | pipeline={args.pipeline}")
        push_to_elasticsearch(
            all_rows, args.index, args.pipeline, args.es_host,
            args.es_api_key, args.es_user, args.es_pass,
            verify_tls=not args.no_verify_tls, batch_size=args.batch_size,
        )
    else:
        print("[i] --push not enabled -- data was only written to the local file, "
              "NOTHING was sent to Elasticsearch.")


if __name__ == "__main__":
    main()
