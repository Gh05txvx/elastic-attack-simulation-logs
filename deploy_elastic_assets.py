#!/usr/bin/env python3
"""
deploy_elastic_assets.py  --  deploy the Elastic/Kibana assets for the lab.

===========================================================================
MAJOR CHANGES VS THE PREVIOUS VERSION
===========================================================================
1. The hand-written ingest pipeline "ad-csv-pipeline" is GONE ENTIRELY.
   All parsing is now done by the OFFICIAL Elastic integration pipelines.
   A new `packages` step installs those packages through the Fleet API so
   their index templates and default_pipelines exist.

2. Every query rule was rewritten against REAL field values. The old rules
   looked for values the products never produce, so they could never fire.
   Examples of what was fixed:

     OLD (never matched)                        NEW (real values)
     ---------------------------------------    --------------------------------
     checkpoint.protection_name:"SQL Injection"  kept, BUT the old generator
       ...while the generator sent "SQLi"        actually sends the real
                                                 protection name now
     checkpoint.protection_name:
       "HTTP Brute Force Attack"                 -> does not exist in Check Point;
                                                    brute force is detected on the
                                                    Windows side (4625/4771/4776)
     checkpoint.protection_name:
       "Command Injection Over HTTP"             -> "Command Injection Over HTTP
                                                     Payload" (CPAI-2018-0567)
     checkpoint.mitre_initial_access:*           still used as enrichment, but the
                                                 primary condition moved to
                                                 checkpoint.attack / protection_name
     event.dataset:"ad.security_csv"             -> "system.security" (official dataset)
     event.code:"4625" (query rule type)         -> THRESHOLD rule type.
                                                    The normal baseline genuinely
                                                    contains 4625 now and then, so a
                                                    plain query rule false-positives
                                                    constantly.

3. event.action is NOT used in any rule. Its values are decided by the official
   pipeline (logged-in, logon-failed, created-process, added-member-to-group,
   ...), not by invented labels like the old "logon-success".

4. The rule set grew from 8 to 28, covering Check Point (firewall/IPS/
   URL Filtering/Anti-Bot/audit), Nginx, IIS and Windows Security/System.
   That includes one EQL sequence rule that correlates the attack chain across
   sources -- the single most useful one for Attack Discovery.

===========================================================================
ASSETS DEPLOYED
===========================================================================
  packages    : install the integration packages (system, iis, nginx, checkpoint)
  space       : the Kibana Space "Security Lab"
  data-views  : one Data View per log source
  ml-jobs     : 3 anomaly detection ML jobs plus their datafeeds
  rules       : 28 detection rules (query / threshold / eql / machine_learning)
  cleanup     : remove all of the above (except the space and the packages)

Usage:
  export KIBANA_URL="https://kibana.lab.local:5601"
  export ES_URL="https://es.lab.local:9200"
  export ES_API_KEY="<base64_api_key>"

  python3 deploy_elastic_assets.py --dry-run
  python3 deploy_elastic_assets.py --step packages
  python3 deploy_elastic_assets.py --step all
"""

import argparse
import json
import os
import sys
from typing import Any, Callable, cast

try:
    import requests
except ImportError:
    print("The 'requests' library is required. Install it first: pip install requests")
    sys.exit(1)

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
KIBANA_URL = os.environ.get("KIBANA_URL", "https://localhost:5601")
ES_URL = os.environ.get("ES_URL", "https://localhost:9200")
API_KEY = os.environ.get("ES_API_KEY", "")
VERIFY_TLS = os.environ.get("VERIFY_TLS", "false").lower() == "true"

# A JSON body sent to, or received from, the Kibana / Elasticsearch APIs.
Json = dict[str, Any]
# A detection rule definition as accepted by the detection engine API.
Rule = dict[str, Any]
# The MITRE ATT&CK `threat` block of a rule.
Threat = list[dict[str, Any]]

SPACE_ID = "security-lab"
SPACE_NAME = "Security Lab"

# Data stream namespace. MUST match --namespace in both generators.
NAMESPACE = os.environ.get("LAB_NAMESPACE", "seclab")

# --------------------------------------------------------------------------
# Index patterns.
# These dataset names are not a free choice -- each package pins them as a
# constant_keyword in its data stream's base-fields.yml:
#     system/security      -> event.dataset = system.security
#     system/system        -> event.dataset = system.system
#     system/application   -> event.dataset = system.application
#     iis/access           -> event.dataset = iis.access
#     nginx/access|error   -> event.dataset = nginx.access | nginx.error
#     checkpoint/firewall  -> event.dataset = checkpoint.firewall
# --------------------------------------------------------------------------
IDX_CHECKPOINT = "logs-checkpoint.firewall-*"
IDX_NGINX_ACCESS = "logs-nginx.access-*"
IDX_NGINX_ERROR = "logs-nginx.error-*"
IDX_IIS = "logs-iis.access-*"
IDX_WIN_SECURITY = "logs-system.security-*"
IDX_WIN_SYSTEM = "logs-system.system-*"
IDX_WIN_APP = "logs-system.application-*"
IDX_WEB_ALL = [IDX_NGINX_ACCESS, IDX_IIS]
IDX_WINDOWS_ALL = [IDX_WIN_SECURITY, IDX_WIN_SYSTEM, IDX_WIN_APP]

# Integration packages that must be installed so their index templates and
# ingest pipelines are available.
REQUIRED_PACKAGES = ["system", "iis", "nginx", "checkpoint"]

DATA_VIEWS = [
    ("log-checkpoint", IDX_CHECKPOINT),
    ("log-nginx", "logs-nginx.*-*"),
    ("log-iis", IDX_IIS),
    ("log-windows-ad", IDX_WIN_SECURITY),
    ("log-windows-system", "logs-system.*-*"),
    ("log-seclab-all", "logs-checkpoint.*-*,logs-nginx.*-*,logs-iis.*-*,logs-system.*-*"),
]

ML_CHECKPOINT = "seclab_checkpoint_ips_anomaly"
ML_WINDOWS_AUTH = "seclab_windows_auth_failure_anomaly"
ML_WEB_ERROR = "seclab_web_http_error_anomaly"
ALL_ML_JOBS = [ML_CHECKPOINT, ML_WINDOWS_AUTH, ML_WEB_ERROR]

# Concrete data stream names for the cleanup step (DELETE _data_stream needs
# exact names, not patterns).
ALL_DATASTREAMS = [
    "logs-checkpoint.firewall-" + NAMESPACE,
    "logs-nginx.access-" + NAMESPACE,
    "logs-nginx.error-" + NAMESPACE,
    "logs-iis.access-" + NAMESPACE,
    "logs-system.security-" + NAMESPACE,
    "logs-system.system-" + NAMESPACE,
    "logs-system.application-" + NAMESPACE,
]

if not VERIFY_TLS:
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def kb_headers() -> dict[str, str]:
    h: dict[str, str] = {"Content-Type": "application/json", "kbn-xsrf": "true"}
    if API_KEY:
        h["Authorization"] = "ApiKey " + API_KEY
    return h


def es_headers() -> dict[str, str]:
    h: dict[str, str] = {"Content-Type": "application/json"}
    if API_KEY:
        h["Authorization"] = "ApiKey " + API_KEY
    return h


def call(method: str, url: str, headers: dict[str, str],
         payload: Json | None = None, dry_run: bool = False, label: str = "",
         quiet_body: bool = False) -> Any:
    print("\n>>> [%s] %s %s" % (label, method, url))
    if payload is not None and not quiet_body:
        print(json.dumps(payload, indent=2, ensure_ascii=False)[:1800])
    if dry_run:
        print("    (dry-run, not sent)")
        return None
    resp = requests.request(method, url, headers=headers, json=payload,
                            verify=VERIFY_TLS, timeout=120)
    ok = 200 <= resp.status_code < 300
    print("    -> HTTP %d %s" % (resp.status_code, "OK" if ok else "FAILED"))
    try:
        body = resp.json()
        if not ok:
            print(json.dumps(body, indent=2, ensure_ascii=False)[:1800])
        return body
    except ValueError:
        if not ok:
            print(resp.text[:1200])
        return resp.text


# ==========================================================================
# Step: install the integration packages via the Fleet API
# ==========================================================================

def step_packages(dry_run: bool) -> None:
    """Install the integration packages so their index templates and official
    ingest pipelines exist. Without this, documents from the generators land in
    an index with dynamic mappings and are NOT parsed at all."""
    print("\n[i] Packages are installed through the Fleet API "
          "(GET the latest version, then POST the install).")
    for pkg in REQUIRED_PACKAGES:
        info_url = KIBANA_URL + "/api/fleet/epm/packages/" + pkg
        if dry_run:
            print("\n>>> [package:%s] GET %s" % (pkg, info_url))
            print("    then POST %s/<latestVersion>  body {\"force\": true}" % info_url)
            continue
        info = call("GET", info_url, kb_headers(), None, dry_run,
                    "package-info:" + pkg, quiet_body=True)
        # Fleet answers either {"item": {...}} or the package object directly,
        # depending on the Kibana version, so handle both shapes.
        version: str | None = None
        if isinstance(info, dict):
            body = cast(Json, info)
            item = cast(Json, body.get("item", body))
            raw = item.get("latestVersion") or item.get("version")
            version = str(raw) if raw else None
        if not version:
            print("    [!] Could not determine the version of package '%s'. "
                  "Install it manually from Kibana > Integrations." % pkg)
            continue
        call("POST", info_url + "/" + version, kb_headers(), {"force": True},
             dry_run, "package-install:%s@%s" % (pkg, version), quiet_body=True)


# ==========================================================================
# Step: Kibana Space
# ==========================================================================

def step_space(dry_run: bool) -> None:
    payload: Json = {
        "id": SPACE_ID,
        "name": SPACE_NAME,
        "description": "Security lab - Attack Discovery validation "
                       "(Check Point, Nginx, IIS, Windows AD)",
        "disabledFeatures": [],
    }
    call("POST", KIBANA_URL + "/api/spaces/space", kb_headers(), payload,
         dry_run, "space")


# ==========================================================================
# Step: Data Views
# ==========================================================================

def step_data_views(dry_run: bool) -> None:
    for name, pattern in DATA_VIEWS:
        payload: Json = {
            "data_view": {
                "title": pattern,
                "name": name,
                "timeFieldName": "@timestamp",
                "allowNoIndex": True,
            },
            "override": True,
        }
        call("POST", KIBANA_URL + "/s/" + SPACE_ID + "/api/data_views/data_view",
             kb_headers(), payload, dry_run, "data-view:" + name)


# ==========================================================================
# Step: ML jobs
# ==========================================================================

def step_ml_jobs(dry_run: bool) -> None:
    # --- 1. Check Point: spikes in IPS / Threat Prevention events --------
    # The datafeed is filtered down to events that actually tripped a signature
    # (checkpoint.protection_name is populated). With match_all, thousands of
    # normal Accept firewall logs would dominate the model and real attacks
    # would not stand out.
    #
    # high_count WITHOUT by_field/partition is deliberate: the population that
    # reaches the model is already 100% attack-flagged, so "which IP differs
    # from the other IPs" is no longer a meaningful signal. What matters is a
    # spike in VOLUME within a bucket.
    cp_job: Json = {
        "description": "Security lab - spike in Check Point IPS / Threat Prevention events",
        "analysis_config": {
            "bucket_span": "15m",
            "detectors": [{
                "function": "high_count",
                "detector_description": "Spike in total Check Point IPS events",
            }],
            "influencers": ["source.ip", "destination.ip",
                            "checkpoint.protection_name", "event.action"],
        },
        "data_description": {"time_field": "@timestamp"},
        "analysis_limits": {"model_memory_limit": "64mb"},
    }
    cp_datafeed: Json = {
        "indices": [IDX_CHECKPOINT],
        "query": {"bool": {"filter": [
            {"exists": {"field": "checkpoint.protection_name"}},
        ]}},
    }

    # --- 2. Windows: spikes in authentication failures -------------------
    # Covers all three paths at once: NTLM (4625, 4776) and Kerberos (4771).
    # No per-user partition, deliberately: the usernames used in a password
    # spray (administrator, svc-sql, backupadmin) never appear in the baseline,
    # so partitioning per user leaves the model cold-started and it fails to
    # recognise the burst. Count TOTAL failures per bucket across all users.
    win_job: Json = {
        "description": "Security lab - spike in Windows/AD authentication failures "
                       "(NTLM 4625/4776 + Kerberos 4771)",
        "analysis_config": {
            "bucket_span": "15m",
            "detectors": [{
                "function": "high_count",
                "detector_description": "Spike in total authentication failures",
            }],
            "influencers": ["user.name", "source.ip", "host.name", "event.code"],
        },
        "data_description": {"time_field": "@timestamp"},
        "analysis_limits": {"model_memory_limit": "64mb"},
    }
    win_datafeed: Json = {
        "indices": [IDX_WIN_SECURITY],
        "query": {"bool": {"filter": [
            {"terms": {"event.code": ["4625", "4771", "4776"]}},
            {"term": {"event.outcome": "failure"}},
        ]}},
    }

    # --- 3. Web: spikes in HTTP errors across Nginx and IIS --------------
    # Web exploitation almost always leaves an unusual trail of 4xx/5xx.
    web_job: Json = {
        "description": "Security lab - spike in HTTP error responses on the web "
                       "servers (Nginx + IIS)",
        "analysis_config": {
            "bucket_span": "15m",
            "detectors": [{
                "function": "high_count",
                "detector_description": "Spike in total HTTP responses >= 400",
            }],
            "influencers": ["source.ip", "url.path",
                            "http.response.status_code", "event.dataset"],
        },
        "data_description": {"time_field": "@timestamp"},
        "analysis_limits": {"model_memory_limit": "64mb"},
    }
    web_datafeed: Json = {
        "indices": IDX_WEB_ALL,
        "query": {"bool": {"filter": [
            {"range": {"http.response.status_code": {"gte": 400}}},
        ]}},
    }

    jobs = [
        (ML_CHECKPOINT, cp_job, cp_datafeed),
        (ML_WINDOWS_AUTH, win_job, win_datafeed),
        (ML_WEB_ERROR, web_job, web_datafeed),
    ]
    for job_id, job_cfg, df_cfg in jobs:
        call("PUT", ES_URL + "/_ml/anomaly_detectors/" + job_id, es_headers(),
             job_cfg, dry_run, "ml-job:" + job_id)
        df_id = "datafeed-" + job_id
        full_df: Json = {"job_id": job_id}
        full_df.update(df_cfg)
        call("PUT", ES_URL + "/_ml/datafeeds/" + df_id, es_headers(), full_df,
             dry_run, "ml-datafeed:" + df_id)
        call("POST", ES_URL + "/_ml/anomaly_detectors/" + job_id + "/_open",
             es_headers(), None, dry_run, "ml-open:" + job_id)
        # start=0 so the datafeed processes ALL history already ingested, not
        # only data that arrives after the job is opened.
        call("POST", ES_URL + "/_ml/datafeeds/" + df_id + "/_start",
             es_headers(), {"start": "0"}, dry_run, "ml-start:" + df_id)
        call("POST", KIBANA_URL + "/api/ml/saved_objects/update_jobs_spaces",
             kb_headers(), {
                 "jobType": "anomaly-detector",
                 "jobIds": [job_id],
                 "spacesToAdd": [SPACE_ID],
                 "spacesToRemove": [],
             }, dry_run, "ml-assign-space:" + job_id)


# ==========================================================================
# Step: Detection Rules
# ==========================================================================

def mitre(tactic_id: str, tactic_name: str, technique_id: str,
          technique_name: str, sub_id: str | None = None,
          sub_name: str | None = None) -> Threat:
    tech: dict[str, Any] = {
        "id": technique_id,
        "name": technique_name,
        "reference": "https://attack.mitre.org/techniques/%s/" % technique_id,
    }
    if sub_id:
        tech["subtechnique"] = [{
            "id": sub_id,
            "name": sub_name,
            "reference": "https://attack.mitre.org/techniques/%s/%s/"
                         % (technique_id, sub_id.split(".")[1]),
        }]
    return [{
        "framework": "MITRE ATT&CK",
        "tactic": {
            "id": tactic_id,
            "name": tactic_name,
            "reference": "https://attack.mitre.org/tactics/%s/" % tactic_id,
        },
        "technique": [tech],
    }]


def _base(rule_id: str, name: str, description: str, risk_score: int,
          severity: str, threat: Threat, tags: list[str]) -> Rule:
    return {
        "rule_id": rule_id,
        "name": name,
        "description": description,
        "risk_score": risk_score,
        "severity": severity,
        "enabled": True,
        "threat": threat,
        "tags": ["seclab"] + tags,
        "author": ["Security Lab"],
        "license": "Elastic License v2",
    }


def query_rule(rule_id: str, name: str, description: str, query: str,
               index: str | list[str], risk_score: int, severity: str,
               threat: Threat, tags: list[str], interval: str = "5m",
               frm: str = "now-10m") -> Rule:
    r = _base(rule_id, name, description, risk_score, severity, threat, tags)
    r.update({
        "type": "query",
        "language": "kuery",
        "query": query,
        "index": index if isinstance(index, list) else [index],
        "from": frm,
        "interval": interval,
    })
    return r


def threshold_rule(rule_id: str, name: str, description: str, query: str,
                   index: str | list[str], risk_score: int, severity: str,
                   threat: Threat, tags: list[str], group_by: list[str],
                   value: int, interval: str = "5m",
                   frm: str = "now-15m") -> Rule:
    r = _base(rule_id, name, description, risk_score, severity, threat, tags)
    r.update({
        "type": "threshold",
        "language": "kuery",
        "query": query,
        "index": index if isinstance(index, list) else [index],
        "threshold": {"field": group_by, "value": value},
        "from": frm,
        "interval": interval,
    })
    return r


def eql_rule(rule_id: str, name: str, description: str, query: str,
             index: str | list[str], risk_score: int, severity: str,
             threat: Threat, tags: list[str], interval: str = "10m",
             frm: str = "now-2h") -> Rule:
    r = _base(rule_id, name, description, risk_score, severity, threat, tags)
    r.update({
        "type": "eql",
        "language": "eql",
        "query": query,
        "index": index if isinstance(index, list) else [index],
        "from": frm,
        "interval": interval,
    })
    return r


def ml_rule(rule_id: str, name: str, description: str, job_id: str,
            risk_score: int, severity: str, threat: Threat, tags: list[str],
            anomaly_threshold: int = 75) -> Rule:
    r = _base(rule_id, name, description, risk_score, severity, threat, tags)
    r.update({
        "type": "machine_learning",
        "machine_learning_job_id": [job_id],
        "anomaly_threshold": anomaly_threshold,
        "from": "now-45m",
        "interval": "15m",
    })
    return r


def build_rules() -> list[Rule]:
    rules: list[Rule] = []

    # ======================================================================
    # CHECK POINT
    # ======================================================================

    # checkpoint.attack = "Web Server Enforcement Violation" is the Attack Name
    # Check Point uses for ALL web exploitation protections (SQLi, XSS, command
    # injection, directory traversal). Confirmed in Check Point Advisories
    # CPAI-2018-0567 / CPAI-2023-0799 / CPAI-2025-0043.
    # Keying off `attack` makes the rule resilient to new protections Check
    # Point adds later.
    rules.append(query_rule(
        "seclab-cp-web-exploit",
        "Security Lab - Check Point IPS: web application exploitation",
        "The Check Point IPS blade flagged a Web Server Enforcement Violation "
        "(SQL injection, XSS, command injection or directory traversal) against "
        "a public-facing application.",
        'event.dataset:"checkpoint.firewall" and '
        'checkpoint.attack:"Web Server Enforcement Violation"',
        IDX_CHECKPOINT, 73, "high",
        mitre("TA0001", "Initial Access", "T1190",
              "Exploit Public-Facing Application"),
        ["checkpoint", "ips"]))

    rules.append(query_rule(
        "seclab-cp-command-injection",
        "Security Lab - Check Point IPS: command injection over HTTP",
        "A Check Point command injection protection fired. If the action is "
        "Detect rather than Prevent, the payload may have reached the server.",
        'event.dataset:"checkpoint.firewall" and checkpoint.protection_name:'
        '("Command Injection Over HTTP Payload" or "Generic HTTP Command Injection")',
        IDX_CHECKPOINT, 90, "critical",
        mitre("TA0002", "Execution", "T1059",
              "Command and Scripting Interpreter"),
        ["checkpoint", "ips"]))

    rules.append(query_rule(
        "seclab-cp-exploit-not-blocked",
        "Security Lab - Check Point IPS: exploitation NOT blocked (Detect)",
        "An IPS protection fired but its action was Detect, not Prevent -- the "
        "attack traffic was forwarded to the server. High triage priority.",
        'event.dataset:"checkpoint.firewall" and '
        'checkpoint.attack:"Web Server Enforcement Violation" and '
        'event.action:"Detect"',
        IDX_CHECKPOINT, 88, "critical",
        mitre("TA0001", "Initial Access", "T1190",
              "Exploit Public-Facing Application"),
        ["checkpoint", "ips"]))

    rules.append(threshold_rule(
        "seclab-cp-recon-scanning",
        "Security Lab - Check Point IPS: scanning from a single source",
        "Many Check Point recon signatures (Scanner Enforcement Violation / "
        "Port Scan) from one IP in a short window. A threshold is used because "
        "sporadic scanning from the internet is normal and does not deserve an "
        "alert per event.",
        'event.dataset:"checkpoint.firewall" and '
        'checkpoint.attack:("Scanner Enforcement Violation" or "Port Scan")',
        IDX_CHECKPOINT, 47, "medium",
        mitre("TA0043", "Reconnaissance", "T1595", "Active Scanning"),
        ["checkpoint", "ips"], group_by=["source.ip"], value=8))

    # A note on the field names below:
    # The official Check Point pipeline RENAMES several fields, so the
    # checkpoint.<x> name no longer exists on the final document. Verified
    # against the official pipeline:
    #     checkpoint.malware_action   -> rule.description  (and it first causes
    #                                    event.category:"malware" to be set)
    #     checkpoint.matched_category -> rule.category
    #     checkpoint.client_ip        -> source.ip
    #     checkpoint.action           -> event.action
    #     checkpoint.severity         -> event.severity (the original is dropped)
    # These, on the other hand, SURVIVE as checkpoint.*:
    #     attack, attack_info, protection_name, protection_type,
    #     confidence_level, operation, audit_status, administrator
    # The rules below use the post-transformation names.
    rules.append(query_rule(
        "seclab-cp-antibot-c2",
        "Security Lab - Check Point Anti-Bot: command-and-control traffic",
        "The Anti-Bot blade detected an internal host communicating with "
        "command-and-control infrastructure. A strong indicator that the host "
        "is already compromised.",
        'event.dataset:"checkpoint.firewall" and event.category:"malware" and '
        'checkpoint.protection_type:"Bot"',
        IDX_CHECKPOINT, 90, "critical",
        mitre("TA0011", "Command and Control", "T1071",
              "Application Layer Protocol"),
        ["checkpoint", "anti-bot"]))

    rules.append(query_rule(
        "seclab-cp-urlf-malicious-category",
        "Security Lab - Check Point URL Filtering: malicious category access",
        "Access to a URL categorised as Botnets / Phishing / Spyware-Malicious "
        "Sites was blocked by URL Filtering. The category lives in rule.category "
        "(the official pipeline renames checkpoint.matched_category to it).",
        'event.dataset:"checkpoint.firewall" and '
        'rule.category:("Botnets" or "Phishing" or "Spyware / Malicious Sites")',
        IDX_CHECKPOINT, 60, "medium",
        mitre("TA0011", "Command and Control", "T1071",
              "Application Layer Protocol"),
        ["checkpoint", "url-filtering"]))

    rules.append(threshold_rule(
        "seclab-cp-admin-login-failure",
        "Security Lab - Check Point: repeated administrator login failures",
        "Several failed administrator logins to SmartConsole/WEB_API from one "
        "address -- an attempt to take over the management server. Grouped by "
        "source.ip (the official pipeline renames checkpoint.client_ip to it).",
        'event.dataset:"checkpoint.firewall" and '
        'checkpoint.audit_status:"Failure" and checkpoint.operation:"Log In"',
        IDX_CHECKPOINT, 73, "high",
        mitre("TA0006", "Credential Access", "T1110", "Brute Force"),
        ["checkpoint", "audit"], group_by=["source.ip"], value=4))

    rules.append(query_rule(
        "seclab-cp-high-severity-threat",
        "Security Lab - Check Point: high severity threat detection",
        "A Check Point Threat Prevention event with severity >= 4 (High/Critical "
        "on the Check Point sk116254 scale) and confidence >= 4. A safety net "
        "for protections that have no dedicated rule yet.",
        'event.dataset:"checkpoint.firewall" and event.severity >= 4 and '
        'checkpoint.confidence_level >= 4',
        IDX_CHECKPOINT, 73, "high",
        mitre("TA0001", "Initial Access", "T1190",
              "Exploit Public-Facing Application"),
        ["checkpoint", "threat-prevention"]))

    rules.append(ml_rule(
        "seclab-cp-anomaly-ml",
        "Security Lab - Check Point IPS: volume anomaly (ML)",
        "A spike in IPS event volume outside the baseline the ML job learned.",
        ML_CHECKPOINT, 55, "medium",
        mitre("TA0001", "Initial Access", "T1190",
              "Exploit Public-Facing Application"),
        ["checkpoint", "ml"]))

    # ======================================================================
    # WEB SERVERS (Nginx + IIS)
    # ======================================================================

    rules.append(query_rule(
        "seclab-web-webshell-access",
        "Security Lab - Web: successful web shell access",
        "A request to an upload path carrying a command parameter, answered "
        "with 200. The classic signature of a web shell already planted in an "
        "upload directory.",
        '(event.dataset:"nginx.access" or event.dataset:"iis.access") and '
        'url.path:*upload* and http.response.status_code:200 and '
        'url.query:(*cmd* or *exec* or *shell*)',
        IDX_WEB_ALL, 90, "critical",
        mitre("TA0003", "Persistence", "T1505", "Server Software Component",
              "T1505.003", "Web Shell"),
        ["web", "nginx", "iis"]))

    rules.append(threshold_rule(
        "seclab-web-server-error-burst",
        "Security Lab - Web: burst of HTTP 5xx from one source",
        "Several 5xx responses from a single source IP. These appear when "
        "exploitation payloads break the application's parser or query before "
        "one finally succeeds. The threshold is deliberately low (3): "
        "legitimate traffic on this application essentially never produces 5xx, "
        "so a handful from one source is already meaningful without "
        "false-positiving.",
        '(event.dataset:"nginx.access" or event.dataset:"iis.access") and '
        'http.response.status_code >= 500',
        IDX_WEB_ALL, 60, "medium",
        mitre("TA0001", "Initial Access", "T1190",
              "Exploit Public-Facing Application"),
        ["web", "nginx", "iis"], group_by=["source.ip"], value=3))

    rules.append(threshold_rule(
        "seclab-web-content-discovery",
        "Security Lab - Web: directory/file scanning (many 404s)",
        "One IP triggering many 404s in a short window -- content discovery "
        "looking for sensitive files (.env, .git/config, wp-login.php, ...).",
        '(event.dataset:"nginx.access" or event.dataset:"iis.access") and '
        'http.response.status_code:404',
        IDX_WEB_ALL, 47, "medium",
        mitre("TA0007", "Discovery", "T1083", "File and Directory Discovery"),
        ["web", "nginx", "iis"], group_by=["source.ip"], value=15))

    rules.append(query_rule(
        "seclab-web-sensitive-path",
        "Security Lab - Web: sensitive file access attempt",
        "Requests to paths that never exist in the legitimate application but "
        "are standard targets for attacker automation.",
        '(event.dataset:"nginx.access" or event.dataset:"iis.access") and '
        'url.path:("/.env" or "/.git/config" or "/phpinfo.php" or '
        '"/wp-login.php" or "/xmlrpc.php" or "/actuator/health")',
        IDX_WEB_ALL, 40, "low",
        mitre("TA0043", "Reconnaissance", "T1595", "Active Scanning"),
        ["web", "nginx", "iis"]))

    rules.append(query_rule(
        "seclab-web-attack-tool-ua",
        "Security Lab - Web: attack tool user agent",
        "A user agent that plainly belongs to automated tooling (sqlmap, nmap, "
        "zgrab). Real tooling can spoof its UA, so treat this as a supporting "
        "signal rather than proof on its own.",
        '(event.dataset:"nginx.access" or event.dataset:"iis.access") and '
        'user_agent.original:(*sqlmap* or *nmap* or *zgrab* or *nikto* or *masscan*)',
        IDX_WEB_ALL, 47, "medium",
        mitre("TA0043", "Reconnaissance", "T1595", "Active Scanning"),
        ["web", "nginx", "iis"]))

    rules.append(ml_rule(
        "seclab-web-anomaly-ml",
        "Security Lab - Web: HTTP error volume anomaly (ML)",
        "A spike in HTTP responses >= 400 outside the learned baseline.",
        ML_WEB_ERROR, 55, "medium",
        mitre("TA0001", "Initial Access", "T1190",
              "Exploit Public-Facing Application"),
        ["web", "ml"]))

    # ======================================================================
    # WINDOWS / ACTIVE DIRECTORY
    # ======================================================================

    # This brute-force rule is a THRESHOLD rule, not a query rule. The normal
    # baseline genuinely contains the odd 4625/4771 (users mistyping their
    # password), so a plain "event.code:4625" query rule false-positives
    # constantly -- a real problem in the previous version.
    rules.append(threshold_rule(
        "seclab-ad-credential-bruteforce",
        "Security Lab - AD: brute force / password spray",
        "Many authentication failures from a single IP in a short window, "
        "covering both the NTLM path (4625, 4776) and Kerberos (4771).",
        'event.dataset:"system.security" and '
        'event.code:("4625" or "4771" or "4776") and event.outcome:"failure"',
        IDX_WIN_SECURITY, 73, "high",
        mitre("TA0006", "Credential Access", "T1110", "Brute Force",
              "T1110.003", "Password Spraying"),
        ["windows", "ad"], group_by=["source.ip"], value=10))

    rules.append(query_rule(
        "seclab-ad-account-lockout",
        "Security Lab - AD: account locked out",
        "Event 4740: an account was locked out after too many failed attempts. "
        "Often collateral damage from a password spray hitting real accounts.",
        'event.dataset:"system.security" and event.code:"4740"',
        IDX_WIN_SECURITY, 60, "medium",
        mitre("TA0006", "Credential Access", "T1110", "Brute Force"),
        ["windows", "ad"]))

    rules.append(query_rule(
        "seclab-ad-webshell-child-process",
        "Security Lab - AD: child process of the IIS worker (w3wp.exe)",
        "Event 4688 with w3wp.exe as the parent. The IIS worker process should "
        "never spawn cmd.exe / powershell.exe / net.exe -- a strong indicator of "
        "execution through a web shell.",
        'event.dataset:"system.security" and event.code:"4688" and '
        'process.parent.name:"w3wp.exe" and '
        'process.name:("cmd.exe" or "powershell.exe" or "pwsh.exe" or '
        '"net.exe" or "net1.exe" or "nltest.exe" or "whoami.exe" or "cscript.exe")',
        IDX_WIN_SECURITY, 90, "critical",
        mitre("TA0003", "Persistence", "T1505", "Server Software Component",
              "T1505.003", "Web Shell"),
        ["windows", "ad"]))

    rules.append(query_rule(
        "seclab-ad-domain-admin-added",
        "Security Lab - AD: new member in a privileged domain group",
        "Event 4728: an account was added to a privileged global security group. "
        "Note: in 4728 the group name lives in TargetUserName, and the official "
        "Elastic pipeline maps it to group.name -- which is why this rule uses "
        "group.name rather than user.name.",
        'event.dataset:"system.security" and event.code:("4728" or "4732" or "4756") and '
        'group.name:("Domain Admins" or "Enterprise Admins" or "Administrators" or '
        '"Schema Admins" or "Account Operators" or "Backup Operators")',
        IDX_WIN_SECURITY, 90, "critical",
        mitre("TA0003", "Persistence", "T1098", "Account Manipulation"),
        ["windows", "ad"]))

    rules.append(query_rule(
        "seclab-ad-account-created",
        "Security Lab - AD: new domain account created",
        "Event 4720. In a controlled environment accounts should only be created "
        "through the official process -- creation outside business hours or by a "
        "service account deserves a look.",
        'event.dataset:"system.security" and event.code:"4720"',
        IDX_WIN_SECURITY, 60, "medium",
        mitre("TA0003", "Persistence", "T1136", "Create Account",
              "T1136.002", "Domain Account"),
        ["windows", "ad"]))

    # TicketEncryptionType 0x17 = RC4-HMAC. These encryption codes come from the
    # official map in Elastic's pipeline (0x12 AES256, 0x17 RC4-HMAC,
    # 0x18 RC4-HMAC-EXP). An RC4-encrypted service ticket request in a modern
    # domain is Kerberoasting.
    rules.append(query_rule(
        "seclab-ad-kerberoasting",
        "Security Lab - AD: Kerberoasting indication (RC4 ticket)",
        "Event 4769 with TicketEncryptionType 0x17 (RC4-HMAC). Modern domains "
        "use AES256 (0x12); requesting RC4 for a service account SPN is the "
        "pattern for harvesting a hash to crack offline.",
        'event.dataset:"system.security" and event.code:"4769" and '
        'winlog.event_data.TicketEncryptionType:"0x17"',
        IDX_WIN_SECURITY, 73, "high",
        mitre("TA0006", "Credential Access", "T1558",
              "Steal or Forge Kerberos Tickets",
              "T1558.003", "Kerberoasting"),
        ["windows", "ad"]))

    rules.append(query_rule(
        "seclab-ad-audit-log-cleared",
        "Security Lab - AD: audit log cleared",
        "Event 1102 (the Security log was cleared). Almost never legitimate in "
        "normal operations and a strong anti-forensics indicator.",
        'event.dataset:"system.security" and event.code:"1102"',
        IDX_WIN_SECURITY, 90, "critical",
        mitre("TA0005", "Defense Evasion", "T1070", "Indicator Removal",
              "T1070.001", "Clear Windows Event Logs"),
        ["windows", "ad"]))

    rules.append(query_rule(
        "seclab-ad-service-installed",
        "Security Lab - Windows: new service installed",
        "Event 7045 on the System channel (Service Control Manager). Installing "
        "a service is a common persistence technique, especially when ImagePath "
        "points at a world-writable directory.",
        'event.dataset:"system.system" and event.code:"7045"',
        IDX_WIN_SYSTEM, 73, "high",
        mitre("TA0003", "Persistence", "T1543",
              "Create or Modify System Process",
              "T1543.003", "Windows Service"),
        ["windows", "system"]))

    rules.append(query_rule(
        "seclab-ad-scheduled-task-created",
        "Security Lab - AD: scheduled task created",
        "Event 4698. The official Elastic pipeline parses TaskContent into "
        "winlog.scheduled_task.*, so the command that will run can be inspected "
        "straight from the alert.",
        'event.dataset:"system.security" and event.code:"4698"',
        IDX_WIN_SECURITY, 60, "medium",
        mitre("TA0003", "Persistence", "T1053", "Scheduled Task/Job",
              "T1053.005", "Scheduled Task"),
        ["windows", "ad"]))

    rules.append(query_rule(
        "seclab-ad-domain-discovery",
        "Security Lab - AD: domain enumeration with LOLBins",
        "Built-in Windows tooling used to map the domain (net group /domain, "
        "nltest /domain_trusts, whoami /all). Unremarkable from an admin "
        "workstation, suspicious from an application server.",
        'event.dataset:"system.security" and event.code:"4688" and '
        'process.name:("net.exe" or "net1.exe" or "nltest.exe" or "whoami.exe" '
        'or "dsquery.exe" or "setspn.exe")',
        IDX_WIN_SECURITY, 47, "medium",
        mitre("TA0007", "Discovery", "T1087", "Account Discovery",
              "T1087.002", "Domain Account"),
        ["windows", "ad"]))

    rules.append(query_rule(
        "seclab-ad-encoded-powershell",
        "Security Lab - AD: PowerShell with an encoded command",
        "Event 4688 whose CommandLine contains -EncodedCommand / -enc. Requires "
        "the GPO 'Include command line in process creation events' to be enabled "
        "so CommandLine is actually populated.",
        'event.dataset:"system.security" and event.code:"4688" and '
        'process.command_line:(*EncodedCommand* or *-enc* or *FromBase64String*)',
        IDX_WIN_SECURITY, 73, "high",
        mitre("TA0005", "Defense Evasion", "T1027",
              "Obfuscated Files or Information",
              "T1027.010", "Command Obfuscation"),
        ["windows", "ad"]))

    rules.append(ml_rule(
        "seclab-ad-anomaly-ml",
        "Security Lab - AD: authentication failure anomaly (ML)",
        "A spike in Windows authentication failures outside the learned baseline.",
        ML_WINDOWS_AUTH, 55, "medium",
        mitre("TA0006", "Credential Access", "T1110", "Brute Force"),
        ["windows", "ad", "ml"]))

    # ======================================================================
    # CROSS-STAGE CORRELATION (EQL sequence)
    # ======================================================================
    # This is the most valuable one for Attack Discovery: a single alert that
    # already ties brute force -> successful logon -> escalation to an admin
    # group.
    rules.append(eql_rule(
        "seclab-ad-chain-bruteforce-to-domain-admin",
        "Security Lab - AD: chain of brute force -> successful logon -> Domain Admins",
        "Three stages within two hours on the same host: repeated authentication "
        "failures, a successful logon, then a member added to a privileged domain "
        "group. This single alert replaces three separate ones and gives Attack "
        "Discovery the full context.",
        'sequence by host.name with maxspan=2h\n'
        '  [ any where event.code in ("4625", "4771", "4776") and '
        'event.outcome == "failure" ]\n'
        '  [ any where event.code == "4624" ]\n'
        '  [ any where event.code in ("4728", "4732", "4756") ]',
        IDX_WIN_SECURITY, 99, "critical",
        mitre("TA0004", "Privilege Escalation", "T1078", "Valid Accounts",
              "T1078.002", "Domain Accounts"),
        ["windows", "ad", "correlation"]))

    return rules


ALL_RULE_IDS = [r["rule_id"] for r in build_rules()]


def upsert_rule(rule: Rule, dry_run: bool) -> bool:
    """Idempotent: POST first, and if the rule_id already exists (409) fall
    back to PUT."""
    label = "rule:" + rule["name"]
    url = KIBANA_URL + "/s/" + SPACE_ID + "/api/detection_engine/rules"
    print("\n>>> [%s]  (type=%s, rule_id=%s)" % (label, rule["type"],
                                                 rule["rule_id"]))
    if rule["type"] in ("query", "threshold", "eql"):
        print("    query: " + rule["query"].replace("\n", " ")[:300])
    if rule["type"] == "threshold":
        print("    threshold: %s >= %d" % (rule["threshold"]["field"],
                                           rule["threshold"]["value"]))
    if dry_run:
        print("    (dry-run, not sent)")
        return True
    resp = requests.post(url, headers=kb_headers(), json=rule,
                         verify=VERIFY_TLS, timeout=60)
    if resp.status_code == 409:
        print("    -> HTTP 409 (rule_id already exists) -> PUT (update in place)")
        resp = requests.put(url, headers=kb_headers(), json=rule,
                            verify=VERIFY_TLS, timeout=60)
    ok = 200 <= resp.status_code < 300
    print("    -> HTTP %d %s" % (resp.status_code, "OK" if ok else "FAILED"))
    if not ok:
        try:
            print(json.dumps(resp.json(), indent=2, ensure_ascii=False)[:1200])
        except ValueError:
            print(resp.text[:1200])
    return ok


def step_detection_rules(dry_run: bool) -> None:
    rules = build_rules()
    ok_count = 0
    for r in rules:
        if upsert_rule(r, dry_run):
            ok_count += 1
    kinds: dict[str, int] = {}
    for r in rules:
        kinds[r["type"]] = kinds.get(r["type"], 0) + 1
    print("\n[i] %d/%d rules succeeded. By type: %s" %
          (ok_count, len(rules),
           ", ".join("%s=%d" % kv for kv in sorted(kinds.items()))))


# ==========================================================================
# Step: cleanup
# ==========================================================================

def step_cleanup(dry_run: bool) -> None:
    """Delete the lab's rules, ML jobs (plus datafeeds) and data streams.
    Does NOT delete the space, the data views or the integration packages
    (those are safe to reuse)."""
    print("\n--- Deleting %d detection rules (by rule_id) ---" % len(ALL_RULE_IDS))
    for rid in ALL_RULE_IDS:
        url = (KIBANA_URL + "/s/" + SPACE_ID +
               "/api/detection_engine/rules?rule_id=" + rid)
        call("DELETE", url, kb_headers(), None, dry_run, "delete-rule:" + rid,
             quiet_body=True)

    print("\n--- Deleting %d ML jobs and datafeeds ---" % len(ALL_ML_JOBS))
    for job_id in ALL_ML_JOBS:
        df = "datafeed-" + job_id
        call("POST", ES_URL + "/_ml/datafeeds/" + df + "/_stop?force=true",
             es_headers(), None, dry_run, "stop-datafeed:" + df, quiet_body=True)
        call("DELETE", ES_URL + "/_ml/datafeeds/" + df, es_headers(), None,
             dry_run, "delete-datafeed:" + df, quiet_body=True)
        call("POST", ES_URL + "/_ml/anomaly_detectors/" + job_id + "/_close?force=true",
             es_headers(), None, dry_run, "close-job:" + job_id, quiet_body=True)
        call("DELETE", ES_URL + "/_ml/anomaly_detectors/" + job_id,
             es_headers(), None, dry_run, "delete-job:" + job_id, quiet_body=True)

    print("\n--- Deleting %d data streams ---" % len(ALL_DATASTREAMS))
    for ds in ALL_DATASTREAMS:
        call("DELETE", ES_URL + "/_data_stream/" + ds, es_headers(), None,
             dry_run, "delete-ds:" + ds, quiet_body=True)

    print("\n[i] Done. An HTTP 404 / 'not found' on any line above is NORMAL "
          "(that asset was simply never created) and can be ignored.")


# ==========================================================================
# CLI
# ==========================================================================

STEPS: dict[str, Callable[[bool], None]] = {
    "cleanup": step_cleanup,
    "packages": step_packages,
    "space": step_space,
    "data-views": step_data_views,
    "ml-jobs": step_ml_jobs,
    "rules": step_detection_rules,
}
ORDER_ALL = ["packages", "space", "data-views", "ml-jobs", "rules"]


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Deploy the Space, Data Views, ML jobs and Detection Rules "
                    "for the security lab into Elastic")
    ap.add_argument("--step", choices=list(STEPS.keys()) + ["all"], default="all")
    ap.add_argument("--dry-run", action="store_true",
                    help="Print every payload without calling the API")
    ap.add_argument("--list-rules", action="store_true",
                    help="Print a summary of every rule, then exit")
    args = ap.parse_args()

    if args.list_rules:
        rules = build_rules()
        print("%-46s %-16s %-9s %s" % ("RULE_ID", "TYPE", "SEVERITY", "NAME"))
        print("-" * 130)
        for r in rules:
            print("%-46s %-16s %-9s %s" % (r["rule_id"], r["type"],
                                           r["severity"], r["name"]))
        print("\nTotal: %d rules" % len(rules))
        return

    if not API_KEY and not args.dry_run:
        print("[!] ES_API_KEY is not set. Export ES_API_KEY=... first, "
              "or use --dry-run to preview.")
        sys.exit(1)

    order = ORDER_ALL if args.step == "all" else [args.step]
    for step in order:
        print("\n" + "=" * 72)
        print("STEP: " + step)
        print("=" * 72)
        STEPS[step](args.dry_run)

    if args.step in ("all", "rules"):
        print("\n[+] Done. Check in Kibana:")
        print("    Space      : %s/s/%s/app/home" % (KIBANA_URL, SPACE_ID))
        print("    Rules      : Security > Rules > Detection rules")
        print("    ML Jobs    : Machine Learning > Anomaly Detection")
        print("    Data Views : Stack Management > Data Views (space %s)" % SPACE_NAME)
        print("\n[i] Recommended run order:")
        print("    1. python3 deploy_elastic_assets.py --step packages")
        print("    2. python3 checkpoint_log_generator.py --push ...   "
              "(or --send-syslog)")
        print("    3. python3 ad_log_generator.py --push ...")
        print("    4. python3 deploy_elastic_assets.py --step ml-jobs   "
              "(after the data is in, so the datafeeds have history)")
        print("    5. python3 deploy_elastic_assets.py --step rules")


if __name__ == "__main__":
    main()
