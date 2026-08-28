#!/usr/bin/env python3
"""
checkpoint_log_generator.py  --  synthetic log generator for the perimeter side
of the lab: Check Point (Log Exporter syslog) plus Nginx (access and error log).

===========================================================================
PRINCIPLE: ZERO GUESSWORK
===========================================================================
Every field name, every value type and every line format comes from an
authoritative source -- nothing is invented. In detail:

CHECK POINT
-----------
  1. The line format and the key/value separators come from the OFFICIAL grok
     and kv processors of the Elastic "checkpoint" integration package,
     firewall data stream:
     packages/checkpoint/data_stream/firewall/elasticsearch/ingest_pipeline/default.yml
       grok  : %{SYSLOG5424PRI}%{NONNEGINT:ver} +TIMESTAMP +HOST +APP +PROC +MSGID +\\[SD\\]
       kv    : field_split '(?<!\\\\")(?<="); (?=\\w)'   -> field separator: '; '
               value_split '(?i)(?<=[0-9a-z]):{1,2}(?=")' -> key/value separator: ':'
               prefix 'checkpoint.'
     So the shape is:  <PRI>1 <ts> <host> CheckPoint <procid> - [k:"v"; k2:"v2"]

  2. Check Point field names come from the official fields.yml of the same
     package (packages/checkpoint/data_stream/firewall/fields/fields.yml) and
     were cross-checked against REAL Check Point logs in Elastic's test corpus:
     packages/checkpoint/data_stream/firewall/_dev/test/pipeline/
       test-checkpoint.log, test-r80x.log, test-r81x.log,
       test-checkpoint-authentication.log, test-packet-drop.log

  3. VALUE TYPES -- this is what gets wrong most often when guessing. From the
     real logs in that corpus:
         severity:"1" / "3" / "4"     -> a NUMBER, not "Low"/"High"/"Critical"
         confidence_level:"5"         -> a NUMBER
         performance_impact:"2" / "3" -> a NUMBER
         protection_type:"IPS" / "anomaly"  (not "signature"/"none")
     The official pipeline runs `convert checkpoint.severity -> event.severity
     type: long`, so filling it with a word like "Critical" makes the
     conversion fail silently and event.severity is NEVER populated.
     The numeric scales come from Check Point sk116254:
         severity           1 Very Low, 2 Low, 3 Medium, 4 High, 5 Critical
         confidence_level   1 Low, 2 Low-Medium, 3 Medium, 4 Medium-High, 5 High
         performance_impact 1..5

  4. There is NO `http_status` field in the Check Point schema. An earlier
     version of this script invented one. HTTP status codes simply are not
     written by the Check Point firewall/IPS blades -- that is the web server's
     job, which is why there are now separate Nginx and IIS generators that do
     carry real status codes.

  5. IPS protection names use REAL values from the Check Point Advisories,
     together with their matching Attack Name:
        protection_name "Command Injection Over HTTP Payload"
              attack    "Web Server Enforcement Violation"   (CPAI-2018-0567)
        protection_name "Web Servers Directory Traversal"
              attack    "Web Server Enforcement Violation"   (CPAI-2025-0043)
        protection_name "Cross-Site Scripting Over HTTP Headers"
              attack    "Web Server Enforcement Violation"   (CPAI-2023-0799)
        protection_name "ZMap Security Scanner"
              attack    "Scanner Enforcement Violation"      (real corpus log)
        protection_name "Host Port Scan"
              attack    "Port Scan"                          (real corpus log)
     In Check Point, `attack` is the Attack Name (the category), `attack_info`
     is the Attack Information (the detail) and `protection_name` is the
     signature name. Those are three distinct roles -- an earlier version of
     this script put "SQLi"/"XSS"/"RCE" in protection_name, values that never
     appear in the real product.

NGINX
-----
  The access log format is the combined log format, confirmed from the official
  grok of the Elastic "nginx" integration package (data_stream/access) and its
  sample logs:
     $remote_addr - $remote_user [$time_local] "$request" $status
     $body_bytes_sent "$http_referer" "$http_user_agent"
     -> timestamp: dd/MMM/yyyy:HH:mm:ss +0000
  The error log format (data_stream/error):
     yyyy/MM/dd HH:mm:ss [level] pid#tid: *connid message, client: <ip>,
     server: <name>, request: "<method> <path> HTTP/1.1", host: "<host>"

===========================================================================
HOW THE DATA REACHES ELASTIC
===========================================================================
Two paths, both of which use the OFFICIAL integration pipelines -- there is no
hand-written ingest pipeline anywhere:

  A. --send-syslog : ship Check Point lines over UDP/TCP to the Check Point
     integration listener on an Elastic Agent. This is the real production path.

  B. --push : write straight into the official data streams via the Bulk API:
        logs-checkpoint.firewall-<ns>   (`message` holds the syslog line)
        logs-nginx.access-<ns>          (`message` holds the access line)
        logs-nginx.error-<ns>           (`message` holds the error line)
     The integration's index template installs its own index.default_pipeline,
     so parsing is still done by the official Elastic pipeline.
     The "checkpoint" and "nginx" packages MUST be installed in Fleet:
        python3 deploy_elastic_assets.py --step packages

Usage:
  python3 checkpoint_log_generator.py --dry-run
  python3 checkpoint_log_generator.py --send-syslog --target-host 10.10.5.20 \
      --target-port 9001 --protocol udp --days-back 5
  python3 checkpoint_log_generator.py --push \
      --es-host https://elasticsearch.lab.example:9200 --es-api-key <key> \
      --namespace seclab --no-verify-tls
"""

import argparse
import base64
import json
import random
import socket
import ssl
import time
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

# An IPS protection entry as stored in IPS_WEB_PROTECTIONS / IPS_RECON_PROTECTIONS:
# (protection_name, attack, attack_info, protection_id, protection_type,
#  severity, confidence_level, performance_impact, industry_reference,
#  mitre_tactic_field, mitre_technique)
Protection = tuple[str, str, str, str, str, int, int, int, str, str, str]
# A document handed to the Bulk API.
Doc = dict[str, Any]

SIM_RUN_ID = uuid.uuid4().hex[:8]
SIM_TAG = "ATTACKSIM-" + SIM_RUN_ID
LAB_TAG = "SECLAB"

# --------------------------------------------------------------------------
# Lab topology
# --------------------------------------------------------------------------
GW_HOSTNAME = "cp-gw01"
GW_IP = "10.10.5.1"                 # checkpoint `origin` -> observer.name/ip
# SIC name: the genuine format is "CN=cp_mgmt,O=<host>..<7 random chars>"
# (see the corpus logs)
ORIGIN_SIC_NAME = "CN=cp_mgmt,O=" + GW_HOSTNAME + "..tmn8s8"
POLICY_NAME = "Standard"

WEB_SERVER_IP = "10.10.20.15"       # the targeted web server (same host as IIS/Nginx)
WEB_SERVER_HOST = "webapp.corp.example"
DNS_SERVER_IP = "10.10.5.10"

# Attacker: public IPs. The same addresses appear in IIS/Nginx as the source of
# exploitation and then in AD as the pivot, so Attack Discovery can stitch all
# three sources into a single incident.
ATTACKER_IPS = ["203.0.113.45", "203.0.113.2", "203.0.113.33"]
SCANNER_IPS = ATTACKER_IPS + ["198.51.100.172", "198.51.100.19", "198.51.100.30"]

INTERNAL_USERS = ["j.smith", "m.jones", "r.brown", "k.taylor",
                  "l.wilson", "helpdesk"]
ADMINS = ["cpadmin@corp.example", "secadmin@corp.example", "WEB_API"]

# --------------------------------------------------------------------------
# Check Point scale values (sk116254) -- written as NUMBERS in the log.
# --------------------------------------------------------------------------
SEV_VERY_LOW, SEV_LOW, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL = 1, 2, 3, 4, 5
CONF_LOW, CONF_LOW_MED, CONF_MED, CONF_MED_HIGH, CONF_HIGH = 1, 2, 3, 4, 5

_seq = 0
_loguid_counter = 0


def _next_seq() -> str:
    global _seq
    _seq += 1
    return str(_seq)


def _next_loguid() -> str:
    """Check Point loguid: {0x<hex>,0x<hex>,0x<hex>,0x<hex>} -- the genuine
    format seen in every corpus log, e.g. {0x5e80a059,0x0,0x6401a8c0,0x3c7878a}"""
    global _loguid_counter
    _loguid_counter += 1
    return "{0x%x,0x%x,0x%x,0x%x}" % (
        int(time.time()), _loguid_counter,
        random.randint(0x1000000, 0xFFFFFFF),
        random.randint(0x1000000, 0xFFFFFFF))


def policy_id_tag() -> str:
    """__policy_id_tag is a genuine Check Point field. The Elastic integration's
    kv processor excludes it (so it never becomes a field), but it is still
    written here so the line is byte-for-byte like a real Log Exporter line."""
    return ("product=VPN-1 & FireWall-1[db_tag={DF903A6D-B97D-1A4D-A054-"
            "2BF3A330CB5A};mgmt=" + GW_HOSTNAME + ";date=1585487925;"
            "policy_name=" + POLICY_NAME + "\\]")


# Can be turned off with --no-sim-comment.
_sim_comment_enabled = True


def build_syslog(ts: datetime, fields: dict[str, str],
                 sim_comment: bool = True) -> str:
    """Assemble one RFC5424 Log Exporter syslog line.

    Field order follows the real logs: gateway metadata first (action, flags,
    ifdir, ...), then the blade-specific fields. Empty fields are dropped --
    that is Log Exporter behaviour too (it does not export empty fields).
    """
    base = {
        "flags": str(random.choice([16384, 44676, 133440, 411908, 444676])),
        "ifdir": "inbound",
        "loguid": _next_loguid(),
        "origin": GW_IP,
        "originsicname": ORIGIN_SIC_NAME,
        "sequencenum": _next_seq(),
        "time": str(int(ts.timestamp())),
        "version": "5",
    }
    merged: dict[str, str] = {}
    merged.update(base)
    merged.update(fields)
    if sim_comment and _sim_comment_enabled:
        # The simulation marker goes into `comment` -- a Check Point field that
        # genuinely exists (fields.yml: comment | keyword | Comment) and holds
        # free text. A new key such as "sim_tag" is deliberately NOT invented,
        # so nothing fabricated ends up in the checkpoint.* namespace.
        merged["comment"] = SIM_TAG + " " + LAB_TAG

    # Only empty values are dropped. There is no None check because no caller
    # ever inserts one: every optional field above is guarded by `if x:` before
    # being added, and the dict is typed dict[str, str] to keep it that way.
    sd = "; ".join('%s:"%s"' % (k, v) for k, v in merged.items() if v != "")
    ts_txt = ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    header = "<134>1 %s %s CheckPoint %d -" % (ts_txt, GW_HOSTNAME,
                                               random.randint(1000, 9999))
    return "%s [%s]" % (header, sd)


# ==========================================================================
# Blade: Firewall  (product "VPN-1 & FireWall-1")
# Fields exactly as in the real test-checkpoint.log / test-r81x.log.
# `service` is the DESTINATION port (the official pipeline maps it to
# destination.port), `service_id` is the service name, `s_port` is the source
# port and `proto` is the IANA protocol number.
# ==========================================================================

SERVICES = [
    ("443", "https", "6"),
    ("80", "http", "6"),
    ("53", "domain-udp", "17"),
    ("445", "microsoft-ds", "6"),
    ("3389", "Remote_Desktop_Protocol", "6"),
    ("123", "ntp-udp", "17"),
]


def fw_accept(ts: datetime, src: str, dst: str, service: str, service_id: str,
              proto: str, rule_name: str = "Allow Web",
              in_zone: str = "External", out_zone: str = "DMZ") -> str:
    return build_syslog(ts, {
        "action": "Accept",
        "ifname": "eth0",
        "logid": "0",
        "__policy_id_tag": policy_id_tag(),
        "src": src,
        "dst": dst,
        "proto": proto,
        "s_port": str(random.randint(1024, 65000)),
        "service": service,
        "service_id": service_id,
        "inzone": in_zone,
        "outzone": out_zone,
        "layer_name": "Network",
        "layer_uuid": "63b7fe60-76d2-4287-bca5-21af87337b0a",
        "match_id": str(random.randint(1, 40)),
        "parent_rule": "0",
        "rule_action": "Accept",
        "rule_name": rule_name,
        "rule_uid": "1fde807b-6300-4b1a-914f-f1c1f3e2e7d2",
        "product": "VPN-1 & FireWall-1",
        "xlatesrc": "0.0.0.0",
        "xlatedst": "0.0.0.0",
        "xlatesport": str(random.randint(1024, 65000)),
        "xlatedport": "0",
        "nat_rulenum": "0",
        "nat_addtnl_rulenum": "0",
    })


def fw_drop(ts: datetime, src: str, dst: str, service: str, service_id: str,
            proto: str, reason: str = "Rulebase drop") -> str:
    return build_syslog(ts, {
        "action": "Drop",
        "ifname": "eth0",
        "logid": "0",
        "__policy_id_tag": policy_id_tag(),
        "src": src,
        "dst": dst,
        "proto": proto,
        "s_port": str(random.randint(1024, 65000)),
        "service": service,
        "service_id": service_id,
        "inzone": "External",
        "outzone": "DMZ",
        "layer_name": "Network",
        "match_id": "0",
        "parent_rule": "0",
        "rule_action": "Drop",
        "rule_name": "Cleanup rule",
        "product": "VPN-1 & FireWall-1",
        "drop_reason": reason,
    })


# ==========================================================================
# Blade: IPS / SmartDefense  (product "SmartDefense")
# --------------------------------------------------------------------------
# Each entry: (protection_name, attack, attack_info, protection_id,
#              protection_type, severity, confidence_level,
#              performance_impact, industry_reference, mitre_tactic_field,
#              mitre_technique)
# protection_name/attack values come from the Check Point Advisories (see the
# module docstring). protection_id follows the genuine Check Point convention
# (e.g. "asm_dynamic_prop_SC_ZGRAB", "HostPortScan").
#
# A note on mitre_*: the fields mitre_initial_access / mitre_credential_access /
# mitre_execution and friends DO exist in the Check Point schema (they are
# declared as keywords in the integration package's fields.yml) and Check Point
# fills them with the ATT&CK tactic/technique its protection maps to. Rules
# should key off protection_name (whose values are certain), with mitre_* as
# enrichment.
# ==========================================================================

IPS_WEB_PROTECTIONS = [
    # SQL injection
    ("SQL Injection", "Web Server Enforcement Violation",
     "SQL Injection Scanning Attempt Over HTTP", "asm_dynamic_prop_SQL_INJECTION",
     "IPS", SEV_CRITICAL, CONF_HIGH, 3, "CVE-2021-27931",
     "mitre_initial_access", "Exploit Public-Facing Application"),
    # Command injection
    ("Command Injection Over HTTP Payload", "Web Server Enforcement Violation",
     "Command Injection Over HTTP Payload", "asm_dynamic_prop_CMD_INJECTION",
     "IPS", SEV_CRITICAL, CONF_HIGH, 3, "CVE-2013-6720",
     "mitre_execution", "Command and Scripting Interpreter"),
    ("Generic HTTP Command Injection", "Web Server Enforcement Violation",
     "Generic HTTP Command Injection", "asm_dynamic_prop_GENERIC_CMD_INJECTION",
     "IPS", SEV_CRITICAL, CONF_MED_HIGH, 3, "CVE-2022-28491",
     "mitre_execution", "Command and Scripting Interpreter"),
    # Cross-site scripting
    ("Cross-Site Scripting Over HTTP Headers", "Web Server Enforcement Violation",
     "Cross-Site Scripting Over HTTP Headers", "asm_dynamic_prop_XSS_HEADERS",
     "IPS", SEV_CRITICAL, CONF_MED_HIGH, 2, "CVE-2005-2869",
     "mitre_initial_access", "Exploit Public-Facing Application"),
    # Directory traversal
    ("Web Servers Directory Traversal", "Web Server Enforcement Violation",
     "Web Servers Directory Traversal", "asm_dynamic_prop_DIR_TRAVERSAL",
     "IPS", SEV_CRITICAL, CONF_HIGH, 3, "CVE-2014-0130",
     "mitre_initial_access", "Exploit Public-Facing Application"),
    ("Web Servers Malicious URL Directory Traversal",
     "Web Server Enforcement Violation",
     "Web Servers Malicious URL Directory Traversal",
     "asm_dynamic_prop_MALICIOUS_URL_DIR_TRAVERSAL",
     "IPS", SEV_HIGH, CONF_MED_HIGH, 2, "CVE-2015-3035",
     "mitre_initial_access", "Exploit Public-Facing Application"),
]

# Protections for routine recon noise (not a full attack chain).
IPS_RECON_PROTECTIONS = [
    ("ZMap Security Scanner", "Scanner Enforcement Violation",
     "ZMap Security Scanner", "asm_dynamic_prop_SC_ZGRAB",
     "IPS", SEV_MEDIUM, CONF_HIGH, 3, "", "mitre_discovery", "Network Service Discovery"),
    ("Host Port Scan", "Port Scan", "Host Port Scan", "HostPortScan",
     "anomaly", SEV_VERY_LOW, CONF_HIGH, 2, "", "mitre_discovery", "Network Service Discovery"),
]

# Exploit payloads. They go into the `resource` field (Check Point maps that to
# url.original -- see the official pipeline: resource -> url.original).
SQLI_PAYLOADS = [
    "/app/search.aspx?q=1%27%20OR%20%271%27%3D%271",
    "/app/report_export.aspx?id=1%20UNION%20SELECT%20username%2Cpassword%20FROM%20users--",
]
XSS_PAYLOADS = [
    "/app/search.aspx?q=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E",
    "/app/profile.aspx?uid=%22%3E%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E",
]
CMDI_PAYLOADS = [
    "/app/report_export.aspx?file=report.pdf%3B%20whoami",
    "/app/upload/report.aspx?cmd=net%20user%20svc-helpdesk%20P%40ssw0rd123%20%2Fadd",
]
TRAVERSAL_PAYLOADS = [
    "/app/report_export.aspx?file=..%2F..%2F..%2F..%2Fwindows%2Fwin.ini",
    "/app/download.aspx?path=%2E%2E%5C%2E%2E%5C%2E%2E%5Cinetpub%5Cwwwroot%5Cweb.config",
]
PAYLOAD_BY_PROTECTION = {
    "SQL Injection": SQLI_PAYLOADS,
    "Command Injection Over HTTP Payload": CMDI_PAYLOADS,
    "Generic HTTP Command Injection": CMDI_PAYLOADS,
    "Cross-Site Scripting Over HTTP Headers": XSS_PAYLOADS,
    "Web Servers Directory Traversal": TRAVERSAL_PAYLOADS,
    "Web Servers Malicious URL Directory Traversal": TRAVERSAL_PAYLOADS,
}

# Protections that this profile has set to Detect rather than Prevent.
# In Check Point, Prevent/Detect is a SETTING on the protection inside the
# Threat Prevention profile -- not something that varies per request. Newer
# protections are commonly left in Staging/Detect first so they cannot break
# legitimate traffic before they have been validated. The consequence is real:
# a payload matching a Detect-mode protection is still FORWARDED to the web
# server, so its trace shows up in the Nginx/IIS logs -- which is exactly what
# makes cross-source correlation meaningful.
IPS_DETECT_MODE_PROTECTIONS = {
    "Generic HTTP Command Injection",
    "Web Servers Malicious URL Directory Traversal",
    # Port-scan anomaly protections are commonly left on Detect only (blocking
    # them risks breaking legitimate scanning). In the real Check Point log
    # used as the reference, "Host Port Scan" is indeed recorded as
    # action:"Detect".
    "Host Port Scan",
}


def ips_action_for(protection_name: str) -> str:
    return "Detect" if protection_name in IPS_DETECT_MODE_PROTECTIONS else "Prevent"


ATTACK_USER_AGENTS = [
    "sqlmap/1.7.11#stable (https://sqlmap.org)",
    "python-requests/2.31.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
]


def ips_event(ts: datetime, protection: Protection, src: str,
              dst: str = WEB_SERVER_IP, action: str = "Prevent",
              resource: str | None = None, method: str = "GET",
              user_agent: str | None = None) -> str:
    """One IPS blade log. An `action` of Prevent/Detect makes the official
    Elastic pipeline set event.kind=alert and event.category=intrusion_detection."""
    (name, attack, attack_info, prot_id, prot_type, sev, conf, perf,
     industry_ref, mitre_field, mitre_value) = protection

    fields = {
        "action": action,
        "ifname": "eth0",
        "__policy_id_tag": policy_id_tag(),
        "src": src,
        "dst": dst,
        "proto": "6",
        "s_port": str(random.randint(1024, 65000)),
        "service": "443",
        "service_id": "https",
        "product": "SmartDefense",
        "attack": attack,
        "attack_info": attack_info,
        "protection_id": prot_id,
        "protection_name": name,
        "protection_type": prot_type,
        # NUMBERS, not words -- see note (3) in the module docstring.
        "severity": str(sev),
        "confidence_level": str(conf),
        "performance_impact": str(perf),
        "smartdefense_profile": "Optimized",
        "layer_name": "IPS",
        "rule_action": action,
        mitre_field: mitre_value,
    }
    if industry_ref:
        fields["industry_reference"] = industry_ref
    if resource:
        fields["resource"] = resource          # -> url.original
        fields["method"] = method              # -> http.request.method
        fields["http_host"] = WEB_SERVER_HOST  # -> url.domain
    if user_agent:
        fields["user_agent"] = user_agent      # -> user_agent.original
    return build_syslog(ts, fields)


# ==========================================================================
# Blade: URL Filtering  (product "URL Filtering")
# matched_category -> rule.category, app_risk -> event.risk_score,
# resource -> url.original  (all mappings taken from the official pipeline).
# ==========================================================================

URL_CATEGORIES_LEGIT = [
    ("https://www.google.com/", "Search Engines / Portals", 1),
    ("https://outlook.office365.com/mail/", "Business Applications", 1),
    ("https://github.com/", "Computers / Internet", 2),
    ("https://zoom.us/j/1234567890", "Business Applications", 1),
    ("https://webapp.corp.example/app/dashboard.aspx", "Business Applications", 1),
]
URL_CATEGORIES_BLOCKED = [
    ("http://c2-panel-x9f2.example/gate.php", "Botnets", 5),
    ("http://free-crypto-miner.example/js/miner.js", "Spyware / Malicious Sites", 5),
    ("http://phish-login-verify.example/office365/login", "Phishing", 5),
]


def urlf_event(ts: datetime, src: str, url: str, category: str, risk: int,
               action: str = "Accept") -> str:
    fields = {
        "action": action,
        "ifname": "eth0",
        "src": src,
        "dst": WEB_SERVER_IP if action == "Accept" else random.choice(ATTACKER_IPS),
        "proto": "6",
        "s_port": str(random.randint(1024, 65000)),
        "service": "443",
        "service_id": "https",
        "product": "URL Filtering",
        "layer_name": "Application",
        "rule_action": action,
        "resource": url,
        "method": "GET",
        "matched_category": category,
        "app_risk": str(risk),
        "appi_name": "Web Browsing",
        "user": random.choice(INTERNAL_USERS),
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    }
    if action == "Drop":
        fields["severity"] = str(SEV_HIGH)
        fields["confidence_level"] = str(CONF_HIGH)
    return build_syslog(ts, fields)


# ==========================================================================
# Blade: Anti-Bot  (product "Anti-Bot")
# malware_action -> rule.description, and it also makes the official pipeline
# set event.category=malware. protection_name carries the family/indicator name.
# ==========================================================================

def antibot_event(ts: datetime, src: str, protection_name: str,
                  malware_family: str, dst: str) -> str:
    return build_syslog(ts, {
        "action": "Prevent",
        "ifname": "eth0",
        "src": src,
        "dst": dst,
        "proto": "6",
        "s_port": str(random.randint(1024, 65000)),
        "service": "80",
        "service_id": "http",
        "product": "Anti-Bot",
        "layer_name": "Threat Prevention",
        "rule_action": "Prevent",
        "protection_name": protection_name,
        "protection_type": "Bot",
        "malware_action": "Communication with C&C site",
        "malware_family": malware_family,
        "severity": str(SEV_CRITICAL),
        "confidence_level": str(CONF_HIGH),
        "mitre_command_and_control": "Application Layer Protocol",
    })


# ==========================================================================
# Blade: Identity Awareness  (product "Identity Awareness")
# Shape and field names match test-r80x.log in the Elastic corpus exactly.
# An action of "Log In" / "Failed Log In" makes the official pipeline set
# event.category=authentication.
# ==========================================================================

def identity_event(ts: datetime, user: str, src: str,
                   success: bool = True) -> str:
    fields = {
        "action": "Log In" if success else "Failed Log In",
        "ifname": "eth0",
        "logid": "131073",
        "product": "Identity Awareness",
        "auth_method": "User Authentication (Active Directory)",
        "auth_status": "Successful Login" if success else "Authentication failure",
        "client_name": "Active Directory Query",
        "client_version": "R81.20",
        "domain_name": "corp.example",
        "identity_src": "AD Query",
        "identity_type": "user",
        "endpoint_ip": src,
        "src": src,
        "snid": uuid.uuid4().hex[:8],
        "src_user_name": user,
        "user": user,
        "roles": "Remote_Access_Users",
        "src_user_group": "Remote_Access_Users; All Users; AD_Users",
    }
    return build_syslog(ts, fields)


# ==========================================================================
# SmartConsole audit  (product "SmartConsole" / "WEB_API")
# Shape and field names match test-checkpoint-authentication.log exactly.
# operation "Log In"/"Log Out" -> event.category=authentication, and
# audit_status "Failure" -> event.outcome=failure (official pipeline mappings).
# ==========================================================================

def audit_event(ts: datetime, administrator: str, client_ip: str,
                success: bool = True, machine: str | None = None,
                product: str = "SmartConsole") -> str:
    fields = {
        "action": "Accept",
        "ifdir": "outbound",
        "product": product,
        "administrator": administrator,
        "client_ip": client_ip,
        "operation": "Log In",
        "operation_number": "10" if success else "11",
        "subject": "Administrator Login",
        "additional_info": ("Authentication method: Active Directory" if success
                            else "Administrator failed to log in: Wrong Password"),
    }
    if machine:
        fields["machine"] = machine
    if not success:
        fields["audit_status"] = "Failure"
    return build_syslog(ts, fields)


# ==========================================================================
# NGINX
# --------------------------------------------------------------------------
# access: combined log format (official grok of the Elastic "nginx" package)
# error : yyyy/MM/dd HH:mm:ss [level] pid#tid: *connid msg, client: ..., ...
# ==========================================================================

NGINX_SERVER_NAME = WEB_SERVER_HOST
NGINX_PATHS = [
    ("GET", "/", 200, 1204),
    ("GET", "/app/dashboard", 200, 8431),
    ("GET", "/app/search?q=report", 200, 3120),
    ("GET", "/api/v1/status", 200, 87),
    ("POST", "/api/v1/login", 200, 412),
    ("GET", "/static/css/site.css", 200, 15320),
    ("GET", "/static/js/app.min.js", 200, 92140),
    ("GET", "/favicon.ico", 404, 555),
    ("GET", "/app/report/export?id=1023", 200, 24880),
]
NGINX_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
]


def nginx_access_line(ts: datetime, remote_addr: str, method: str, path: str,
                      status: int, body_bytes: int, referer: str | None = None,
                      user_agent: str | None = None,
                      remote_user: str | None = None) -> str:
    """Combined log format. nginx local time: dd/MMM/yyyy:HH:mm:ss +0000.
    Empty fields are written as '-' (genuine nginx behaviour)."""
    t = ts.astimezone(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return '%s - %s [%s] "%s %s HTTP/1.1" %d %d "%s" "%s"' % (
        remote_addr,
        remote_user if remote_user else "-",
        t,
        method, path,
        status, body_bytes,
        referer if referer else "-",
        user_agent if user_agent else "-",
    )


def nginx_error_line(ts: datetime, level: str, message: str, client: str,
                     method: str, path: str, host: str,
                     referer: str | None = None,
                     conn_id: int | None = None) -> str:
    """nginx error log format (see the official grok of the nginx package,
    data_stream/error). Error log timestamps carry NO timezone offset -- the
    official pipeline parses them as 'yyyy/MM/dd H:m:s' and treats them as UTC
    when event.timezone is absent.
    """
    t = ts.astimezone(timezone.utc).strftime("%Y/%m/%d %H:%M:%S")
    line = '%s [%s] %d#%d: *%d %s, client: %s, server: %s, request: "%s %s HTTP/1.1", host: "%s"' % (
        t, level, random.randint(10000, 99999), random.randint(0, 12),
        conn_id if conn_id else random.randint(1000, 999999),
        message, client, NGINX_SERVER_NAME, method, path, host)
    if referer:
        line += ', referrer: "%s"' % referer
    return line


# ==========================================================================
# Diurnal shape
# ==========================================================================

def hourly_weight(hour: int) -> float:
    if 8 <= hour <= 18:
        return 1.0
    if 19 <= hour <= 22 or 6 <= hour < 8:
        return 0.35
    return 0.08


def spread_over_day(day_start: datetime, target_count: int) -> list[datetime]:
    """Exactly `target_count` timestamps in one day, hour drawn by weight."""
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


def internal_ip() -> str:
    return "10.10." + str(random.randint(1, 30)) + "." + str(random.randint(10, 250))


def external_ip() -> str:
    """A legitimate visitor's public IP.

    RFC 5737 reserves 192.0.2.0/24 (TEST-NET-1) for documentation, so this
    repository never labels a real third party's address. Swap in a routable
    range if you want geoip enrichment to resolve in a demo.
    """
    return "192.0.2.%d" % random.randint(1, 254)


# ==========================================================================
# BASELINE
# ==========================================================================

def baseline_firewall(day_start: datetime, count: int) -> list[str]:
    msgs: list[str] = []
    for ts in spread_over_day(day_start, count):
        service, service_id, proto = random.choice(SERVICES)
        src = external_ip() if random.random() < 0.5 else internal_ip()
        dst = WEB_SERVER_IP if service in ("443", "80") else DNS_SERVER_IP
        if random.random() < 0.06:
            msgs.append(fw_drop(ts, src, dst, service, service_id, proto))
        else:
            msgs.append(fw_accept(ts, src, dst, service, service_id, proto))
    return msgs


def baseline_url_filtering(day_start: datetime, count: int,
                           blocked_ratio: float = 0.04) -> list[str]:
    msgs: list[str] = []
    for ts in spread_over_day(day_start, count):
        src = internal_ip()
        if random.random() < blocked_ratio:
            url, cat, risk = random.choice(URL_CATEGORIES_BLOCKED)
            msgs.append(urlf_event(ts, src, url, cat, risk, action="Drop"))
        else:
            url, cat, risk = random.choice(URL_CATEGORIES_LEGIT)
            msgs.append(urlf_event(ts, src, url, cat, risk, action="Accept"))
    return msgs


def baseline_ips_recon(day_start: datetime, count: int) -> list[str]:
    """Routine internet-wide scanning noise. It is always present on a real
    gateway, and it matters: without it the IPS baseline would be zero and the
    attack chain would stand out merely as "the only IPS events that exist"
    rather than as a genuine anomaly."""
    msgs: list[str] = []
    for ts in spread_over_day(day_start, count):
        protection = random.choice(IPS_RECON_PROTECTIONS)
        msgs.append(ips_event(ts, protection, random.choice(SCANNER_IPS),
                              action=ips_action_for(protection[0]),
                              user_agent="Mozilla/5.0 zgrab/0.x"))
    return msgs


def baseline_identity(day_start: datetime, count: int) -> list[str]:
    msgs: list[str] = []
    for ts in spread_over_day(day_start, count):
        user = random.choice(INTERNAL_USERS)
        msgs.append(identity_event(ts, user, internal_ip(),
                                   success=random.random() > 0.05))
    return msgs


def baseline_audit(day_start: datetime, count: int) -> list[str]:
    msgs: list[str] = []
    for ts in spread_over_day(day_start, count):
        admin = random.choice(ADMINS)
        msgs.append(audit_event(
            ts, admin, internal_ip(),
            success=random.random() > 0.08,
            machine="mgmt-console.corp.example",
            product="WEB_API" if admin == "WEB_API" else "SmartConsole"))
    return msgs


def baseline_nginx(day_start: datetime, count: int) -> tuple[list[str], list[str]]:
    access: list[str] = []
    error: list[str] = []
    for ts in spread_over_day(day_start, count):
        method, path, status, size = random.choice(NGINX_PATHS)
        src = external_ip() if random.random() < 0.6 else internal_ip()
        ua = random.choice(NGINX_UAS)
        ref = "https://" + NGINX_SERVER_NAME + "/" if random.random() < 0.5 else None
        access.append(nginx_access_line(ts, src, method, path, status, size,
                                        referer=ref, user_agent=ua))
        if status == 404:
            error.append(nginx_error_line(
                ts, "error",
                'open() "/usr/share/nginx/html%s" failed (2: No such file or directory)' % path,
                src, method, path, NGINX_SERVER_NAME, referer=ref))
    # a little plausible operational noise
    for ts in spread_over_day(day_start, max(1, count // 40)):
        error.append(nginx_error_line(
            ts, "warn",
            "upstream server temporarily disabled while connecting to upstream",
            internal_ip(), "GET", "/api/v1/status", NGINX_SERVER_NAME))
    return access, error


NGINX_SCAN_PATHS = ["/.env", "/.git/config", "/wp-login.php", "/phpinfo.php",
                    "/admin/config.php", "/xmlrpc.php", "/actuator/health",
                    "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"]
NGINX_SCAN_UAS = ["Mozilla/5.0 zgrab/0.x", "Go-http-client/1.1",
                  "python-requests/2.31.0", "curl/8.4.0"]


def baseline_nginx_scanning(day_start: datetime,
                            count: int) -> tuple[list[str], list[str]]:
    access: list[str] = []
    error: list[str] = []
    for ts in spread_over_day(day_start, count):
        path = random.choice(NGINX_SCAN_PATHS)
        src = random.choice(SCANNER_IPS)
        ua = random.choice(NGINX_SCAN_UAS)
        access.append(nginx_access_line(ts, src, "GET", path, 404, 555,
                                        user_agent=ua))
        error.append(nginx_error_line(
            ts, "error",
            'open() "/usr/share/nginx/html%s" failed (2: No such file or directory)' % path,
            src, "GET", path, NGINX_SERVER_NAME))
    return access, error


# ==========================================================================
# ATTACK CHAIN
# --------------------------------------------------------------------------
# One coherent story that continues into ad_log_generator.py:
#   1. Recon         : port scan plus scanner signatures (IPS)
#   2. Initial Access: web exploitation (IPS Prevent/Detect + Nginx 4xx/5xx)
#   3. Web shell     : a request gets through, status 200 in Nginx
#   4. C2            : Anti-Bot detects command-and-control traffic
#   5. (continues on the Windows side: 4688 -> DC brute force -> Domain Admins)
# ==========================================================================

def attack_chain(start_ts: datetime, count_per_stage: int,
                 attacker_ip: str) -> tuple[list[str], list[str], list[str]]:
    """Return (checkpoint_msgs, nginx_access, nginx_error)."""
    cp: list[str] = []
    nx_a: list[str] = []
    nx_e: list[str] = []
    t = start_ts

    # --- Stage 1: Recon --------------------------------------------------
    for _ in range(max(2, count_per_stage // 3)):
        t += timedelta(seconds=random.randint(1, 5))
        cp.append(ips_event(t, IPS_RECON_PROTECTIONS[1], attacker_ip,
                            action="Detect"))
    for _ in range(max(2, count_per_stage // 3)):
        t += timedelta(seconds=random.randint(1, 6))
        path = random.choice(NGINX_SCAN_PATHS)
        cp.append(ips_event(t, IPS_RECON_PROTECTIONS[0], attacker_ip,
                            action="Prevent", resource=path,
                            user_agent="Mozilla/5.0 zgrab/0.x"))
        nx_a.append(nginx_access_line(t, attacker_ip, "GET", path, 404, 555,
                                      user_agent="Mozilla/5.0 zgrab/0.x"))

    # --- Stage 2: Initial Access (exploit a public app, T1190) -----------
    t += timedelta(seconds=random.randint(20, 90))
    # The attacker cycles through every payload type rather than drawing one
    # kind repeatedly -- that is what automated tooling does. Cycling also
    # guarantees the Detect-mode protections get hit, so there is always a
    # "the attack reached the origin" trace to correlate against.
    for i in range(count_per_stage):
        t += timedelta(seconds=random.randint(2, 25))
        protection = IPS_WEB_PROTECTIONS[i % len(IPS_WEB_PROTECTIONS)]
        payloads = PAYLOAD_BY_PROTECTION.get(protection[0])
        resource = random.choice(payloads) if payloads else None
        action = ips_action_for(protection[0])
        ua = random.choice(ATTACK_USER_AGENTS)
        method = "POST" if "Command Injection" in protection[0] else "GET"
        cp.append(ips_event(t, protection, attacker_ip, action=action,
                            resource=resource, method=method, user_agent=ua))
        if resource:
            # Blocked at the gateway -> 403 at the web server. What gets
            # through (a Detect-mode protection) reaches the application:
            # injection payloads usually break the parser or the query, so
            # mostly 500, occasionally a successful 200.
            status, size = (403, 199) if action == "Prevent" else \
                           random.choice([(500, 620), (500, 620), (500, 620),
                                          (200, 3120)])
            nx_a.append(nginx_access_line(t, attacker_ip, method, resource,
                                          status, size, user_agent=ua))
            if status >= 500:
                nx_e.append(nginx_error_line(
                    t, "error",
                    "FastCGI sent in stderr: \"PHP message: PHP Warning: "
                    "unexpected token in expression\" while reading response header from upstream",
                    attacker_ip, method, resource, NGINX_SERVER_NAME))

    # --- Stage 3: a web shell is planted successfully (T1505.003) --------
    t += timedelta(minutes=random.randint(1, 4))
    webshell_reqs = [
        ("/app/upload/report.aspx?cmd=whoami", 200, 88),
        ("/app/upload/report.aspx?cmd=net+user+svc-helpdesk+P%40ssw0rd123+%2Fadd", 200, 64),
        ("/app/upload/report.aspx?cmd=ipconfig+%2Fall", 200, 1420),
    ]
    for path, status, size in webshell_reqs:
        t += timedelta(seconds=random.randint(4, 30))
        nx_a.append(nginx_access_line(t, attacker_ip, "GET", path, status, size,
                                      user_agent="python-requests/2.31.0"))
        cp.append(ips_event(t, IPS_WEB_PROTECTIONS[1], attacker_ip,
                            action="Detect", resource=path, method="GET",
                            user_agent="python-requests/2.31.0"))

    # --- Stage 4: C2 (T1071) --------------------------------------------
    t += timedelta(minutes=random.randint(1, 5))
    for _ in range(max(2, count_per_stage // 4)):
        t += timedelta(seconds=random.randint(20, 120))
        cp.append(antibot_event(t, WEB_SERVER_IP, "Trojan.Win32.Generic.TC",
                                "Generic", random.choice(ATTACKER_IPS)))

    # --- Stage 5: attempt to take over the management server (T1078) -----
    # From the compromised web server the attacker tries to log into
    # SmartConsole. Every attempt comes from a SINGLE source (the pivot IP),
    # which is what distinguishes it from an admin's everyday mistyped password.
    t += timedelta(minutes=random.randint(2, 8))
    for admin in ["admin", "administrator", "cpadmin", "cpadmin@corp.example",
                  "secadmin@corp.example", "backupadmin"]:
        t += timedelta(seconds=random.randint(3, 20))
        cp.append(audit_event(t, admin, WEB_SERVER_IP, success=False,
                              machine=WEB_SERVER_HOST, product="SmartConsole"))

    return cp, nx_a, nx_e


# ==========================================================================
# Shipping
# ==========================================================================

def send_syslog(messages: list[str], host: str, port: int, protocol: str,
                delay: float, octet_framing: bool = False) -> None:
    if protocol == "udp":
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for msg in messages:
                sock.sendto(msg.encode("utf-8"), (host, port))
                if delay:
                    time.sleep(delay)
        finally:
            sock.close()
    else:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((host, port))
        try:
            for msg in messages:
                data = msg.encode("utf-8")
                if octet_framing:
                    sock.sendall(str(len(data)).encode() + b" " + data)
                else:
                    sock.sendall(data + b"\n")
                if delay:
                    time.sleep(delay)
        finally:
            sock.close()


def bulk_push(batches: list[tuple[str, list[Doc]]], es_host: str,
              es_api_key: str | None = None, es_user: str | None = None,
              es_pass: str | None = None, verify_tls: bool = True,
              batch_size: int = 500) -> None:
    """batches: list of (data_stream_name, [document, ...])."""
    url = es_host.rstrip("/") + "/_bulk"
    headers: dict[str, str] = {"Content-Type": "application/x-ndjson"}
    if es_api_key:
        headers["Authorization"] = "ApiKey " + es_api_key
    elif es_user and es_pass:
        token = base64.b64encode((es_user + ":" + es_pass).encode()).decode()
        headers["Authorization"] = "Basic " + token

    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    grand_sent = grand_err = 0
    for ds_name, docs in batches:
        if not docs:
            continue
        sent = errors = shown = 0
        for i in range(0, len(docs), batch_size):
            chunk = docs[i:i + batch_size]
            lines: list[str] = []
            for doc in chunk:
                lines.append(json.dumps({"create": {"_index": ds_name}}))
                lines.append(json.dumps(doc, ensure_ascii=False))
            body = ("\n".join(lines) + "\n").encode("utf-8")
            req = urllib.request.Request(url, data=body, headers=headers,
                                         method="POST")
            with urllib.request.urlopen(req, context=ctx) as resp:
                result = json.loads(resp.read().decode())
            sent += len(chunk)
            if result.get("errors"):
                for item in result.get("items", []):
                    res = item.get("create", item.get("index", {}))
                    if res.get("error"):
                        errors += 1
                        if shown < 3:
                            shown += 1
                            print("      ERROR:", json.dumps(res["error"])[:400])
        grand_sent += sent
        grand_err += errors
        flag = "  <-- ERRORS" if errors else ""
        print("    -> %-38s %5d docs, %d error(s)%s" % (ds_name, sent, errors, flag))
    print("[+] Sent %d documents in total, %d error(s)" % (grand_sent, grand_err))
    if grand_err:
        print("[!] Errors usually mean the integration package is not installed in Fleet.")
        print("    Run: python3 deploy_elastic_assets.py --step packages")


def raw_docs(lines: list[str], timestamp_now: str,
             extra: Doc | None = None) -> list[Doc]:
    """Wrap raw log lines as bulk documents. The official integration pipelines
    all read the raw line from the `message` field (checkpoint, nginx and iis
    alike), then overwrite @timestamp with the time parsed out of the line."""
    out: list[Doc] = []
    for line in lines:
        doc = {
            "@timestamp": timestamp_now,
            "message": line,
            "tags": [LAB_TAG, SIM_TAG],
            "labels": {"sim_run_id": SIM_RUN_ID, "lab_tag": LAB_TAG},
        }
        if extra:
            doc.update(extra)
        out.append(doc)
    return out


def write_lines(path: str, lines: list[str], label: str) -> None:
    p = Path(path)
    if str(p.parent) not in ("", "."):
        p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8") as f:
        for line in lines:
            f.write(line + "\n")
    print("[+] Wrote %d %s lines to %s" % (len(lines), label, p))


# ==========================================================================
# CLI
# ==========================================================================

def main() -> None:
    ap = argparse.ArgumentParser(
        description="Check Point (Log Exporter syslog) and Nginx log generator "
                    "in native formats, parsed by the official Elastic "
                    "integration pipelines")

    ap.add_argument("--days-back", type=int, default=5,
                    help="Days of baseline history to generate (ML job training data)")
    ap.add_argument("--fw-per-day", type=int, default=600,
                    help="Firewall blade logs per day")
    ap.add_argument("--urlf-per-day", type=int, default=200,
                    help="URL Filtering blade logs per day")
    ap.add_argument("--ips-recon-per-day", type=int, default=45,
                    help="Scanning noise that trips IPS signatures, per day")
    ap.add_argument("--identity-per-day", type=int, default=40,
                    help="Identity Awareness blade logs per day")
    ap.add_argument("--audit-per-day", type=int, default=12,
                    help="SmartConsole/WEB_API audit logs per day")
    ap.add_argument("--nginx-per-day", type=int, default=500,
                    help="Normal requests to Nginx per day")
    ap.add_argument("--nginx-scan-per-day", type=int, default=40,
                    help="Bot scanning noise against Nginx per day")

    ap.add_argument("--attack-count", type=int, default=15,
                    help="Events per stage of the attack chain")
    ap.add_argument("--attack-instances", type=int, default=1)
    ap.add_argument("--attack-minutes-ago", type=int, default=3,
                    help="How many minutes before now the attack chain is placed "
                         "(default 3, which falls inside the rule window 'from: now-10m')")
    ap.add_argument("--attack-spread", choices=["recent", "scattered"],
                    default="recent",
                    help="'recent': close to now, so scheduled rules fire. "
                         "'scattered': spread across --days-back, giving a richer "
                         "ML baseline but NOT firing scheduled rules.")

    ap.add_argument("--skip-baseline", action="store_true")
    ap.add_argument("--skip-attack", action="store_true")
    ap.add_argument("--skip-nginx", action="store_true")
    ap.add_argument("--skip-checkpoint", action="store_true")
    ap.add_argument("--no-sim-comment", action="store_true",
                    help="Do not insert the simulation marker into the Check Point "
                         "`comment` field (the ECS tags marker on the --push path "
                         "is unaffected)")

    # path A: syslog to an Elastic Agent
    ap.add_argument("--send-syslog", action="store_true",
                    help="Ship Check Point lines over syslog to an Elastic Agent listener")
    ap.add_argument("--target-host")
    ap.add_argument("--target-port", type=int)
    ap.add_argument("--protocol", choices=["udp", "tcp"], default="udp")
    ap.add_argument("--octet-framing", action="store_true")
    ap.add_argument("--delay", type=float, default=0.01)

    # path B: bulk API
    ap.add_argument("--push", action="store_true")
    ap.add_argument("--es-host")
    ap.add_argument("--es-api-key")
    ap.add_argument("--es-user")
    ap.add_argument("--es-pass")
    ap.add_argument("--namespace", default="seclab")
    ap.add_argument("--no-verify-tls", action="store_true")
    ap.add_argument("--batch-size", type=int, default=500)

    ap.add_argument("--checkpoint-file", help="Write the Check Point syslog lines to a file")
    ap.add_argument("--nginx-access-file", help="Write nginx access.log to a file")
    ap.add_argument("--nginx-error-file", help="Write nginx error.log to a file")
    ap.add_argument("--dry-run", action="store_true",
                    help="Print a sample of each log type, then stop")
    ap.add_argument("--seed", type=int, default=None)

    args = ap.parse_args()
    if args.seed is not None:
        random.seed(args.seed)

    # the simulation marker in the `comment` field can be switched off
    if args.no_sim_comment:
        global _sim_comment_enabled
        _sim_comment_enabled = False

    now = datetime.now(timezone.utc)
    cp_msgs: list[str] = []
    nginx_access: list[str] = []
    nginx_error: list[str] = []

    if not args.skip_baseline:
        for d in range(args.days_back, 0, -1):
            day = (now - timedelta(days=d)).replace(hour=0, minute=0, second=0,
                                                    microsecond=0)
            if not args.skip_checkpoint:
                cp_msgs += baseline_firewall(day, args.fw_per_day)
                cp_msgs += baseline_url_filtering(day, args.urlf_per_day)
                cp_msgs += baseline_ips_recon(day, args.ips_recon_per_day)
                cp_msgs += baseline_identity(day, args.identity_per_day)
                cp_msgs += baseline_audit(day, args.audit_per_day)
            if not args.skip_nginx:
                a, e = baseline_nginx(day, args.nginx_per_day)
                nginx_access += a
                nginx_error += e
                a, e = baseline_nginx_scanning(day, args.nginx_scan_per_day)
                nginx_access += a
                nginx_error += e
        print("[i] Baseline over %d day(s): checkpoint=%d nginx_access=%d nginx_error=%d" %
              (args.days_back, len(cp_msgs), len(nginx_access), len(nginx_error)))

    if not args.skip_attack:
        n_cp = n_a = n_e = 0
        used_ips: list[str] = []
        for i in range(args.attack_instances):
            if args.attack_spread == "scattered" and args.days_back > 0:
                start = now - timedelta(days=random.uniform(0.5, args.days_back))
            else:
                start = (now - timedelta(minutes=args.attack_minutes_ago)
                         - timedelta(minutes=i * 20))
            aip = ATTACKER_IPS[i % len(ATTACKER_IPS)]
            used_ips.append(aip)
            c, a, e = attack_chain(start, args.attack_count, aip)
            if not args.skip_checkpoint:
                cp_msgs += c
                n_cp += len(c)
            if not args.skip_nginx:
                nginx_access += a
                nginx_error += e
                n_a += len(a)
                n_e += len(e)
        print("[i] Attack chain x%d (%s): checkpoint=%d nginx_access=%d nginx_error=%d"
              % (args.attack_instances, args.attack_spread, n_cp, n_a, n_e))
        print("[i] attacker_ip: %s" % ", ".join(used_ips))

    # Sort by the timestamp embedded in each line. For Check Point syslog the
    # "<134>1 " prefix has a fixed width, so string order already matches time
    # order.
    cp_msgs.sort()
    nginx_access.sort(key=lambda s: s.split("[")[1][:20] if "[" in s else s)
    nginx_error.sort()

    total = len(cp_msgs) + len(nginx_access) + len(nginx_error)
    print("[i] Total: %d lines | %s" % (total, SIM_TAG))

    if args.dry_run:
        def show(label: str, lines: list[str], n: int = 4) -> None:
            print("\n" + "=" * 72)
            print("%s  (%d lines)" % (label, len(lines)))
            print("=" * 72)
            for line in lines[:n]:
                print(line)
        show("CHECK POINT -> logs-checkpoint.firewall-" + args.namespace, cp_msgs, 3)
        # show an IPS sample so the attack/protection fields are visible
        ips_samples = [m for m in cp_msgs if 'product:"SmartDefense"' in m]
        if ips_samples:
            print("\n--- IPS sample (SmartDefense blade) ---")
            for line in ips_samples[:2]:
                print(line)
        show("NGINX ACCESS -> logs-nginx.access-" + args.namespace, nginx_access, 4)
        show("NGINX ERROR  -> logs-nginx.error-" + args.namespace, nginx_error, 3)
        return

    if args.checkpoint_file and cp_msgs:
        write_lines(args.checkpoint_file, cp_msgs, "Check Point syslog")
    if args.nginx_access_file and nginx_access:
        write_lines(args.nginx_access_file, nginx_access, "nginx access")
    if args.nginx_error_file and nginx_error:
        write_lines(args.nginx_error_file, nginx_error, "nginx error")

    if args.send_syslog:
        if not args.target_host or not args.target_port:
            raise SystemExit("--send-syslog requires --target-host and --target-port")
        if not cp_msgs:
            print("[!] No Check Point messages to send.")
        else:
            print("[i] Sending %d Check Point lines to %s:%d over %s" %
                  (len(cp_msgs), args.target_host, args.target_port,
                   args.protocol.upper()))
            send_syslog(cp_msgs, args.target_host, args.target_port,
                        args.protocol, args.delay, args.octet_framing)
            print("[+] Syslog send complete.")
        if nginx_access or nginx_error:
            print("[i] Note: Nginx logs are NOT sent over syslog (the nginx "
                  "integration reads them from a file). Use --push, or "
                  "--nginx-access-file/--nginx-error-file and point an Elastic "
                  "Agent at those files.")

    if args.push:
        if not args.es_host:
            raise SystemExit("--push requires --es-host")
        ns = args.namespace
        ts_now = now.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        print("[i] Pushing to %s (namespace=%s)" % (args.es_host, ns))
        batches: list[tuple[str, list[Doc]]] = []
        if cp_msgs:
            batches.append(("logs-checkpoint.firewall-" + ns,
                            raw_docs(cp_msgs, ts_now,
                                     extra={"observer": {"vendor": "Checkpoint"}})))
        if nginx_access:
            batches.append(("logs-nginx.access-" + ns,
                            raw_docs(nginx_access, ts_now)))
        if nginx_error:
            batches.append(("logs-nginx.error-" + ns,
                            raw_docs(nginx_error, ts_now)))
        bulk_push(batches, args.es_host, args.es_api_key, args.es_user,
                  args.es_pass, verify_tls=not args.no_verify_tls,
                  batch_size=args.batch_size)
        print("[+] Filter this run in Discover:   tags: \"" + SIM_TAG + "\"")
        print("[+] Filter every lab run:          tags: \"" + LAB_TAG + "\"")

    if not args.push and not args.send_syslog:
        print("[i] Neither --push nor --send-syslog was set: nothing was sent.")


if __name__ == "__main__":
    main()
