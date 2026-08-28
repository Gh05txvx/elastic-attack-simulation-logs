#!/usr/bin/env python3
"""
edr_log_generator.py  --  synthetic log generator for the endpoint side of the
lab: SentinelOne and CrowdStrike Falcon.

===========================================================================
PRINCIPLE: ZERO GUESSWORK
===========================================================================
Same rule as the other generators in this repository. Every field name and
every enumerated value below was taken from an authoritative source, not from
memory:

SENTINELONE
-----------
  1. Document shape for the `threat` and `alert` data streams comes from the
     REAL fixtures in Elastic's sentinel_one integration package:
     packages/sentinel_one/data_stream/threat/_dev/test/pipeline/test-pipeline-threat.log
     packages/sentinel_one/data_stream/alert/_dev/test/pipeline/test-pipeline-alert.log

  2. Enumerated values are only ones observed in that corpus, so nothing is
     invented:
       threatInfo.classification      Trojan, Malware, PUA, Exploit, Downloader
       threatInfo.confidenceLevel     malicious
       threatInfo.analystVerdict      true_positive, undefined
       threatInfo.incidentStatus      resolved, unresolved
       threatInfo.mitigationStatus    mitigated, not_mitigated
       threatInfo.detectionType       static, dynamic
       threatInfo.initiatedBy         agent_policy, star_active_response
       agentMitigationMode            protect, detect

  3. ruleInfo.severity drives event.severity. The official pipeline maps the
     WORD to a number: low=21, medium=47, high=73, critical=99. Sending a
     number instead leaves event.severity unset.

  4. The `activity` data stream is deliberately NOT generated. Its
     `activityType` is a numeric code and SentinelOne publishes no complete
     public list of those codes; the corpus only pins down two of them.
     Inventing the rest would be exactly the guesswork this project avoids.

CROWDSTRIKE FALCON
------------------
  1. Document shape comes from the REAL fixtures of Elastic's crowdstrike
     package, data stream `falcon`:
     packages/crowdstrike/data_stream/falcon/_dev/test/pipeline/
       test-falcon-epp-detection-summary.log, test-falcon-incident-summary.log,
       test-falcon-user-activity.log, test-falcon-auth-activity.log,
       test-falcon-firewall.log

  2. Every event is wrapped in the Falcon SIEM Connector envelope:
       {"metadata": {"customerIDString", "offset", "eventType",
                     "eventCreationTime", "version"},
        "event": { ... }}

  3. SEVERITY -- note this is the OPPOSITE of Check Point. Here the WORD is
     authoritative: the official pipeline maps SeverityName to event.severity
     (Low/Info -> 21, Medium -> 47, High -> 73, Critical -> 99). The numeric
     `Severity` field rides along, and for EppDetectionSummaryEvent the corpus
     pins the full scale: Informational 10, Low 30, Medium 50, High 70,
     Critical 90.

  4. Taxonomy values are only ones observed in the corpus:
       Tactic     Execution, Malware, Machine Learning, Defense Evasion,
                  Custom Intelligence, Falcon Overwatch
       Technique  Malicious Activity, Malicious File, Masquerading, Ransomware,
                  PUP, User Execution, Indicator of Attack, Sensor-based ML
       Objective  Falcon Detection Method, Follow Through, KeepAccess
       Name       NGAV, Known Malware, Suspicious Activity, Attacker Methodology
       PatternDispositionDescription -- five verified strings, see DISPOSITIONS

===========================================================================
HOW THE DATA REACHES ELASTIC
===========================================================================
Identical to the other generators: the product's native JSON goes into the
`message` field of a document written straight to the official data stream, and
the integration's own index template supplies the default_pipeline that parses
it. No hand-written ingest pipeline anywhere.

    logs-sentinel_one.threat-<ns>     one JSON object per threat
    logs-sentinel_one.alert-<ns>      one JSON object per alert
    logs-crowdstrike.falcon-<ns>      SIEM Connector envelope per event

The "sentinel_one" and "crowdstrike" packages MUST be installed in Fleet:
    python3 deploy_elastic_assets.py --step packages

Usage:
  python3 edr_log_generator.py --dry-run
  python3 edr_log_generator.py --push \
      --es-host https://elasticsearch.lab.example:9200 --es-api-key <key> \
      --namespace seclab --no-verify-tls --days-back 5
"""

import argparse
import base64
import hashlib
import json
import random
import ssl
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

# A document handed to the Bulk API.
Doc = dict[str, Any]

SIM_RUN_ID = uuid.uuid4().hex[:8]
SIM_TAG = "ATTACKSIM-" + SIM_RUN_ID
LAB_TAG = "SECLAB"

# --------------------------------------------------------------------------
# Lab identity -- kept identical to ad_log_generator.py and
# checkpoint_log_generator.py so all five sources describe one incident.
# --------------------------------------------------------------------------
DOMAIN_NETBIOS = "CORP"
DOMAIN_DNS = "corp.example"

DC_HOST = "DC01"
WEB_HOST = "WEB-PROD-01"
WEB_IP = "10.10.20.15"
WORKSTATIONS = ["WS-FIN-01", "WS-FIN-02", "WS-HR-05", "WS-IT-03", "LAPTOP-0231"]
ALL_HOSTS = [WEB_HOST, DC_HOST] + WORKSTATIONS

NORMAL_USERS = ["j.smith", "m.jones", "r.brown", "k.taylor",
                "l.wilson", "helpdesk", "svc-backup"]
CONSOLE_ADMINS = ["secadmin@corp.example", "socanalyst@corp.example"]

# Attacker infrastructure -- RFC 5737 TEST-NET-3, same addresses the perimeter
# and Windows generators use.
ATTACKER_IPS = ["203.0.113.45", "203.0.113.2", "203.0.113.33"]

# Tenant identifiers. Format follows the corpus: a 32-char hex customer id.
CUSTOMER_ID = "4a1b2c3d4e5f60718293a4b5c6d7e8f9"
S1_ACCOUNT_ID = "1234567890123456789"
S1_ACCOUNT_NAME = "Default"
S1_SITE_ID = "1234567890123456799"
S1_SITE_NAME = "Default site"
S1_GROUP_ID = "1234567890123456809"
S1_GROUP_NAME = "Default Group"

_offset = random.randint(10000, 90000)


def _next_offset() -> int:
    global _offset
    _offset += random.randint(1, 25)
    return _offset


def _hex(n: int) -> str:
    return uuid.uuid4().hex[:n]


def _sha256(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()


def _sha1(seed: str) -> str:
    return hashlib.sha1(seed.encode()).hexdigest()


def _md5(seed: str) -> str:
    return hashlib.md5(seed.encode()).hexdigest()


def _s1_time(ts: datetime) -> str:
    """SentinelOne timestamps: ISO8601 with microseconds and a Z suffix."""
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def _epoch_ms(ts: datetime) -> int:
    return int(ts.timestamp() * 1000)


def _epoch_s(ts: datetime) -> int:
    return int(ts.timestamp())


def _mac() -> str:
    return "-".join("%02x" % random.randint(0, 255) for _ in range(6))


def _agent_uuid() -> str:
    return _hex(32)


# ==========================================================================
# SENTINELONE -- threat  (-> logs-sentinel_one.threat-<ns>)
# --------------------------------------------------------------------------
# Only values observed in the official corpus are used; see the module
# docstring for the full list.
# ==========================================================================

S1_CLASSIFICATIONS = ["Trojan", "Malware", "PUA", "Exploit", "Downloader"]
S1_ENGINES = [
    ["SentinelOne Cloud"],
    ["On-Write DFI - Suspicious"],
    ["Documents, Scripts", "On-Write ABC"],
]


def s1_threat(ts: datetime, host: str, file_name: str, file_path: str,
              classification: str, user: str,
              mitigation_status: str = "mitigated",
              analyst_verdict: str = "undefined",
              incident_status: str = "unresolved",
              detection_type: str = "static",
              initiated_by: str = "agent_policy",
              os_name: str = "windows",
              process_cmdline: str | None = None) -> str:
    """One SentinelOne threat object, as returned by the /threats API.

    The three top-level sections (agentDetectionInfo, agentRealtimeInfo,
    threatInfo) and their field names come from the real corpus fixture.
    """
    agent_id = str(random.randint(10**18, 10**19 - 1))
    threat_id = str(random.randint(10**18, 10**19 - 1))
    sha1 = _sha1(file_name + host + str(ts))
    internal_ip = "10.10.%d.%d" % (random.randint(1, 30), random.randint(10, 250))

    obj: Doc = {
        "agentDetectionInfo": {
            "accountId": S1_ACCOUNT_ID,
            "accountName": S1_ACCOUNT_NAME,
            "agentDetectionState": None,
            "agentDomain": DOMAIN_NETBIOS,
            "agentIpV4": internal_ip,
            "agentIpV6": None,
            "agentLastLoggedInUpn": None,
            "agentLastLoggedInUserMail": None,
            "agentLastLoggedInUserName": user,
            "agentMitigationMode": "protect",
            "agentOsName": os_name,
            "agentOsRevision": "19045",
            "agentRegisteredAt": _s1_time(ts - timedelta(days=random.randint(30, 300))),
            "agentUuid": _agent_uuid(),
            "agentVersion": "23.4.2.350",
            "cloudProviders": {},
            "externalIp": internal_ip,
            "groupId": S1_GROUP_ID,
            "groupName": S1_GROUP_NAME,
            "siteId": S1_SITE_ID,
            "siteName": S1_SITE_NAME,
        },
        "agentRealtimeInfo": {
            "accountId": S1_ACCOUNT_ID,
            "accountName": S1_ACCOUNT_NAME,
            "activeThreats": random.randint(0, 5),
            "agentComputerName": host,
            "agentDecommissionedAt": None,
            "agentDomain": DOMAIN_NETBIOS,
            "agentId": agent_id,
            "agentInfected": mitigation_status == "not_mitigated",
            "agentIsActive": True,
            "agentIsDecommissioned": False,
            "agentMachineType": "server" if host in (WEB_HOST, DC_HOST) else "laptop",
            "agentMitigationMode": "protect",
            "agentNetworkStatus": "connected",
            "agentOsName": os_name,
            "agentOsRevision": "19045",
            "agentOsType": os_name,
            "agentUuid": _agent_uuid(),
            "agentVersion": "23.4.2.350",
            "groupId": S1_GROUP_ID,
            "groupName": S1_GROUP_NAME,
            "networkInterfaces": [{
                "id": str(random.randint(10**18, 10**19 - 1)),
                "inet": [internal_ip],
                "inet6": [],
                "name": "Ethernet",
                "physical": _mac(),
            }],
            "operationalState": "na",
            "rebootRequired": False,
            "scanAbortedAt": None,
            "scanFinishedAt": _s1_time(ts - timedelta(hours=random.randint(1, 40))),
            "scanStartedAt": _s1_time(ts - timedelta(hours=random.randint(41, 60))),
            "scanStatus": "finished",
            "siteId": S1_SITE_ID,
            "siteName": S1_SITE_NAME,
            "storageName": None,
            "storageType": None,
            "userActionsNeeded": [],
        },
        "containerInfo": {"id": None, "image": None, "labels": None, "name": None},
        "id": threat_id,
        "indicators": [],
        "kubernetesInfo": {
            "cluster": None, "controllerKind": None, "controllerLabels": None,
            "controllerName": None, "namespace": None, "namespaceLabels": None,
            "node": None, "pod": None, "podLabels": None,
        },
        "mitigationStatus": [],
        "threatInfo": {
            "analystVerdict": analyst_verdict,
            "analystVerdictDescription": {
                "undefined": "Undefined",
                "true_positive": "True positive",
            }.get(analyst_verdict, "Undefined"),
            "automaticallyResolved": incident_status == "resolved",
            "browserType": None,
            "certificateId": "",
            "classification": classification,
            "classificationSource": "Cloud",
            "cloudFilesHashVerdict": "black",
            "collectionId": str(random.randint(10**18, 10**19 - 1)),
            "confidenceLevel": "malicious",
            "createdAt": _s1_time(ts),
            "detectionEngines": [{"key": "sentinelone_cloud", "title": "SentinelOne Cloud"}],
            "detectionType": detection_type,
            "engines": random.choice(S1_ENGINES),
            "externalTicketExists": False,
            "externalTicketId": None,
            "failedActions": False,
            "fileExtension": file_name.rsplit(".", 1)[-1].upper() if "." in file_name else "",
            "fileExtensionType": "Executable",
            "filePath": file_path,
            "fileSize": random.randint(20000, 4000000),
            "fileVerificationType": "NotSigned",
            "identifiedAt": _s1_time(ts),
            "incidentStatus": incident_status,
            "incidentStatusDescription": incident_status.capitalize(),
            "initiatedBy": initiated_by,
            "initiatedByDescription": {
                "agent_policy": "Agent Policy",
                "star_active_response": "STAR Active Response",
            }.get(initiated_by, "Agent Policy"),
            "initiatingUserId": None,
            "initiatingUsername": None,
            "isFileless": False,
            "isValidCertificate": False,
            "maliciousProcessArguments": process_cmdline,
            "md5": None,
            "mitigatedPreemptively": mitigation_status == "mitigated",
            "mitigationStatus": mitigation_status,
            "mitigationStatusDescription": (
                "Mitigated" if mitigation_status == "mitigated" else "Not mitigated"),
            "originatorProcess": file_name,
            "pendingActions": False,
            "processUser": DOMAIN_NETBIOS + "\\" + user,
            "publisherName": "",
            "reachedEventsLimit": False,
            "rebootRequired": False,
            "sha1": sha1,
            "sha256": None,
            "storyline": _hex(16).upper(),
            "threatId": threat_id,
            "threatName": file_name,
            "updatedAt": _s1_time(ts + timedelta(seconds=random.randint(5, 900))),
        },
        "whiteningOptions": [],
    }
    return json.dumps(obj, separators=(",", ":"))


# ==========================================================================
# SENTINELONE -- alert  (-> logs-sentinel_one.alert-<ns>)
# --------------------------------------------------------------------------
# These are STAR custom-rule alerts. ruleInfo.severity is a WORD; the official
# pipeline turns it into event.severity (low 21 / medium 47 / high 73 /
# critical 99).
# ==========================================================================

def s1_alert(ts: datetime, host: str, rule_name: str, rule_description: str,
             severity: str, user: str,
             src_proc_name: str, src_proc_cmdline: str, src_proc_path: str,
             parent_name: str, parent_cmdline: str, parent_path: str,
             tgt_proc_name: str | None = None,
             tgt_proc_cmdline: str | None = None,
             indicator_name: str = "",
             indicator_category: str = "",
             indicator_description: str = "",
             src_ip: str | None = None, dst_ip: str | None = None,
             dst_port: str | None = None) -> str:
    """One SentinelOne alert object, as returned by the /cloud-detection API."""
    internal_ip = "10.10.%d.%d" % (random.randint(1, 30), random.randint(10, 250))
    pid = str(random.randint(1000, 60000))
    ppid = str(random.randint(1000, 60000))
    obj: Doc = {
        "agentDetectionInfo": {
            "machineType": "server" if host in (WEB_HOST, DC_HOST) else "laptop",
            "name": host,
            "osFamily": "windows",
            "osName": "Windows Server 2022",
            "osRevision": "20348",
            "siteId": S1_SITE_ID,
            "uuid": _agent_uuid(),
            "version": "23.4.2.350",
        },
        "alertInfo": {
            "alertId": str(random.randint(10**18, 10**19 - 1)),
            "analystVerdict": "UNDEFINED",
            "createdAt": _s1_time(ts),
            "dnsRequest": "",
            "dnsResponse": "",
            "dstIp": dst_ip or "",
            "dstPort": dst_port or "",
            "dvEventId": _hex(16),
            "eventType": "PROCESSCREATION",
            "hitType": "Events",
            "incidentStatus": "UNRESOLVED",
            "indicatorCategory": indicator_category,
            "indicatorDescription": indicator_description,
            "indicatorName": indicator_name,
            "loginAccountDomain": "",
            "loginAccountSid": "",
            "loginIsAdministratorEquivalent": "",
            "loginIsSuccessful": "",
            "loginType": "",
            "loginsUserName": "",
            "modulePath": "",
            "moduleSha1": "",
            "netEventDirection": "",
            "registryKeyPath": "",
            "registryOldValue": "",
            "registryOldValueType": "",
            "registryPath": "",
            "registryValue": "",
            "reportedAt": _s1_time(ts + timedelta(seconds=random.randint(1, 30))),
            "source": "STAR",
            "srcIp": src_ip or internal_ip,
            "srcMachineIp": internal_ip,
            "srcPort": "",
            "tiIndicatorComparisonMethod": "",
            "tiIndicatorSource": "",
            "tiIndicatorType": "",
            "tiIndicatorValue": "",
            "updatedAt": _s1_time(ts + timedelta(seconds=random.randint(1, 60))),
        },
        "containerInfo": {"id": "", "image": "", "labels": "", "name": ""},
        "kubernetesInfo": {
            "cluster": "", "controllerKind": "", "controllerLabels": "",
            "controllerName": "", "namespace": "", "namespaceLabels": "",
            "node": "", "pod": "", "podLabels": "",
        },
        "ruleInfo": {
            "description": rule_description,
            "id": str(random.randint(10**18, 10**19 - 1)),
            "name": rule_name,
            "scopeLevel": "Account",
            "severity": severity,          # WORD -> event.severity
            "treatAsThreat": "UNDEFINED",
        },
        "sourceParentProcessInfo": {
            "commandline": parent_cmdline,
            "fileHashMd5": _md5(parent_name),
            "fileHashSha1": _sha1(parent_name),
            "fileHashSha256": _sha256(parent_name),
            "filePath": parent_path,
            "fileSignerIdentity": "MICROSOFT WINDOWS",
            "integrityLevel": "SYSTEM",
            "name": parent_name,
            "pid": ppid,
            "pidStarttime": _s1_time(ts - timedelta(minutes=random.randint(5, 600))),
            "storyline": _hex(16).upper(),
            "subsystem": "SYS_WIN32",
            "uniqueId": _hex(16),
            "user": DOMAIN_NETBIOS + "\\" + user,
        },
        "sourceProcessInfo": {
            "commandline": src_proc_cmdline,
            "fileHashMd5": _md5(src_proc_name),
            "fileHashSha1": _sha1(src_proc_name),
            "fileHashSha256": _sha256(src_proc_name),
            "filePath": src_proc_path,
            "fileSignerIdentity": "MICROSOFT WINDOWS",
            "integrityLevel": "HIGH",
            "name": src_proc_name,
            "pid": pid,
            "pidStarttime": _s1_time(ts),
            "storyline": _hex(16).upper(),
            "subsystem": "SYS_WIN32",
            "uniqueId": _hex(16),
            "user": DOMAIN_NETBIOS + "\\" + user,
        },
        "targetProcessInfo": {
            "tgtFileCreatedAt": _s1_time(ts),
            "tgtFileHashSha1": _sha1(tgt_proc_name or src_proc_name),
            "tgtFileHashSha256": _sha256(tgt_proc_name or src_proc_name),
            "tgtFileId": _hex(16),
            "tgtFileIsSigned": "signed",
            "tgtFileModifiedAt": _s1_time(ts),
            "tgtFileOldPath": "",
            "tgtFilePath": src_proc_path,
            "tgtProcCmdLine": tgt_proc_cmdline or src_proc_cmdline,
            "tgtProcImagePath": src_proc_path,
            "tgtProcIntegrityLevel": "HIGH",
            "tgtProcName": tgt_proc_name or src_proc_name,
            "tgtProcPid": pid,
            "tgtProcSignedStatus": "signed",
            "tgtProcStorylineId": _hex(16).upper(),
            "tgtProcUid": _hex(16),
            "tgtProcessStartTime": _s1_time(ts),
        },
    }
    return json.dumps(obj, separators=(",", ":"))


# ==========================================================================
# CROWDSTRIKE FALCON -- SIEM Connector envelope
# --------------------------------------------------------------------------
# Every event is {"metadata": {...}, "event": {...}}. The metadata field names
# and the eventType values come from the official corpus.
# ==========================================================================

def _cs_envelope(ts: datetime, event_type: str, event: dict[str, Any]) -> str:
    obj: Doc = {
        "metadata": {
            "customerIDString": CUSTOMER_ID,
            "offset": _next_offset(),
            "eventType": event_type,
            "eventCreationTime": _epoch_ms(ts),
            "version": "1.0",
        },
        "event": event,
    }
    return json.dumps(obj, separators=(",", ":"))


# SeverityName -> numeric Severity, exactly as paired in the corpus for
# EppDetectionSummaryEvent. The official pipeline reads the NAME, not the
# number, so the name is what actually drives event.severity.
CS_SEVERITY = {
    "Informational": 10,
    "Low": 30,
    "Medium": 50,
    "High": 70,
    "Critical": 90,
}

# Verbatim strings from the corpus.
DISPOSITIONS = {
    "prevented": "Prevention, process was blocked from execution.",
    "detected": "Detection, standard detection.",
    "would_block": ("Detection, process would have been blocked if related "
                    "prevention policy setting was enabled."),
    "would_kill": ("Detection, process would have been killed if related "
                   "prevention policy setting was enabled."),
}
DISPOSITION_VALUE = {"prevented": 2048, "detected": 1024,
                     "would_block": 2304, "would_kill": 2560}


def cs_detection(ts: datetime, host: str, user: str, file_name: str,
                 file_path: str, cmdline: str,
                 parent_name: str, parent_path: str, parent_cmdline: str,
                 severity_name: str, tactic: str, technique: str,
                 detect_name: str, description: str,
                 disposition: str = "detected",
                 objective: str = "Falcon Detection Method",
                 grandparent_name: str = "services.exe") -> str:
    """EppDetectionSummaryEvent -- the modern Falcon endpoint detection.

    Chosen over the older DetectionSummaryEvent because the corpus pins its
    complete severity scale (Informational 10 ... Critical 90), so no value
    here has to be guessed.
    """
    agent_id = _hex(32)
    sha256 = _sha256(file_name + host)
    return _cs_envelope(ts, "EppDetectionSummaryEvent", {
        "AgentId": agent_id,
        "AggregateId": "aggind:%s:%d" % (agent_id, random.randint(10**10, 10**11)),
        "AssociatedFile": file_path + "\\" + file_name,
        "CommandLine": cmdline,
        "CompositeId": "%s:ind:%s:%d" % (_hex(32), agent_id, random.randint(10**10, 10**11)),
        "DataDomains": "Endpoint",
        "Description": description,
        "FalconHostLink": ("https://falcon.crowdstrike.com/activity-v2/detections/"
                           + _hex(32)),
        "FileName": file_name,
        "FilePath": file_path,
        "GrandParentCommandLine": "C:\\Windows\\system32\\" + grandparent_name,
        "GrandParentImageFileName": grandparent_name,
        "GrandParentImageFilePath": "\\Device\\HarddiskVolume2\\Windows\\System32\\" + grandparent_name,
        "HostGroups": _hex(32),
        "Hostname": host,
        "IOCType": "hash_sha256",
        "IOCValue": sha256,
        "LocalIP": WEB_IP if host == WEB_HOST else
                   "10.10.%d.%d" % (random.randint(1, 30), random.randint(10, 250)),
        "LocalIPv6": "",
        "LogonDomain": DOMAIN_NETBIOS,
        "MACAddress": _mac(),
        "MD5String": _md5(file_name + host),
        "Name": detect_name,
        "Objective": objective,
        "ParentCommandLine": parent_cmdline,
        "ParentImageFileName": parent_name,
        "ParentImageFilePath": parent_path + "\\" + parent_name,
        "ParentProcessId": random.randint(10**10, 10**11),
        "PatternDispositionDescription": DISPOSITIONS[disposition],
        "PatternDispositionFlags": {
            "Indicator": False,
            "Detect": disposition != "prevented",
            "InddetMask": False,
            "SensorOnly": False,
            "Rooting": False,
            "KillProcess": disposition == "prevented",
            "KillSubProcess": False,
            "QuarantineMachine": False,
            "QuarantineFile": False,
            "PolicyDisabled": False,
            "KillParent": False,
            "OperationBlocked": disposition == "prevented",
            "ProcessBlocked": disposition == "prevented",
            "RegistryOperationBlocked": False,
            "CriticalProcessDisabled": False,
            "BootupSafeguardEnabled": False,
            "FsOperationBlocked": False,
            "HandleOperationDowngraded": False,
            "KillActionFailed": False,
            "BlockingUnsupportedOrDisabled": False,
            "SuspendProcess": False,
            "SuspendParent": False,
        },
        "PatternDispositionValue": DISPOSITION_VALUE[disposition],
        "PatternId": random.randint(1000, 9999),
        "ProcessEndTime": 0,
        "ProcessId": random.randint(10**10, 10**11),
        "ProcessStartTime": _epoch_s(ts),
        "SHA1String": _sha1(file_name + host),
        "SHA256String": sha256,
        "Severity": CS_SEVERITY[severity_name],
        "SeverityName": severity_name,      # WORD -> event.severity
        "SourceProducts": "Falcon Insight",
        "SourceVendors": "CrowdStrike",
        "Tactic": tactic,
        "Technique": technique,
        "Type": "ldt",
        "UserName": user,
    })


def cs_incident(ts_start: datetime, ts_end: datetime, host_id: str,
                lm_host_ids: list[str], fine_score: float,
                state: str = "open", lateral_movement: int = 0,
                user_id: str = "") -> str:
    """IncidentSummaryEvent -- CrowdScore incident, the event that ties several
    detections on several hosts into one story."""
    return _cs_envelope(ts_end, "IncidentSummaryEvent", {
        "FalconHostLink": ("https://falcon.crowdstrike.com/crowdscore/incidents/"
                           "details/inc:%s" % _hex(24)),
        "FineScore": fine_score,
        "HostID": host_id,
        "IncidentEndTime": _epoch_s(ts_end),
        "IncidentID": "inc:%s:%s" % (_hex(16), _hex(12)),
        "IncidentStartTime": _epoch_s(ts_start),
        "IncidentType": 1,
        "LMHostIDs": lm_host_ids,
        "LateralMovement": lateral_movement,
        "State": state,
        "UserId": user_id,
    })


def cs_user_activity(ts: datetime, user_id: str, user_ip: str,
                     operation: str, service: str,
                     audit_kv: list[dict[str, str]]) -> str:
    """UserActivityAuditEvent -- console operator actions (e.g. changing the
    status of a detection)."""
    return _cs_envelope(ts, "UserActivityAuditEvent", {
        "Attributes": {kv["Key"]: kv["ValueString"] for kv in audit_kv},
        "AuditKeyValues": audit_kv,
        "OperationName": operation,
        "ServiceName": service,
        "UTCTimestamp": _epoch_s(ts),
        "UserId": user_id,
        "UserIp": user_ip,
    })


def cs_auth_activity(ts: datetime, user_id: str, user_ip: str,
                     operation: str, success: bool,
                     service: str = "CrowdStrike Falcon Console") -> str:
    """AuthActivityAuditEvent -- console authentication."""
    return _cs_envelope(ts, "AuthActivityAuditEvent", {
        "Attributes": {"eventType": operation},
        "AuditKeyValues": [{"Key": "eventType", "ValueString": operation}],
        "OperationName": operation,
        "ServiceName": service,
        "Success": success,
        "UTCTimestamp": _epoch_s(ts),
        "UserId": user_id,
        "UserIp": user_ip,
    })


def cs_firewall(ts: datetime, host: str, local_addr: str, local_port: str,
                remote_addr: str, remote_port: str, rule_name: str,
                rule_group: str, rule_action: str, image_file: str,
                cmdline: str, direction: str = "0",
                protocol: str = "6") -> str:
    """FirewallMatchEvent -- Falcon Firewall rule match.

    ConnectionDirection "0" is outbound and "1" inbound in the corpus sample;
    Protocol carries the IANA number as a string, matching that sample.
    """
    return _cs_envelope(ts, "FirewallMatchEvent", {
        "CommandLine": cmdline,
        "ConnectionDirection": direction,
        "CustomerId": CUSTOMER_ID,
        "DeviceId": _hex(32),
        "EventType": "FirewallRuleIP4Matched",
        "Flags": {"Audit": False, "Log": True, "Monitor": True},
        "HostName": host,
        "ICMPCode": "",
        "ICMPType": "",
        "ImageFileName": image_file,
        "Ipv": "ipv4",
        "LocalAddress": local_addr,
        "LocalPort": local_port,
        "MatchCount": 1,
        "MatchCountSinceLastReport": 1,
        "NetworkProfile": "2",
        "PID": str(random.randint(10**10, 10**11)),
        "PolicyID": _hex(32),
        "PolicyName": "PROD-FW-Workstation-General",
        "Protocol": protocol,
        "RemoteAddress": remote_addr,
        "RemotePort": remote_port,
        "RuleAction": rule_action,
        "RuleDescription": "",
        "RuleFamilyID": _hex(32),
        "RuleGroupName": rule_group,
        "RuleId": str(random.randint(10**18, 10**19 - 1)),
        "RuleName": rule_name,
        "Status": "",
        "Timestamp": ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "TreeID": str(random.randint(10**14, 10**15)),
    })


# ==========================================================================
# Diurnal shape
# ==========================================================================

def hourly_weight(hour: int) -> float:
    if 8 <= hour <= 18:
        return 1.0
    if 19 <= hour <= 22 or 6 <= hour < 8:
        return 0.3
    return 0.05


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
    return "10.10.%d.%d" % (random.randint(1, 30), random.randint(10, 250))


# ==========================================================================
# BASELINE
# --------------------------------------------------------------------------
# What a healthy EDR estate actually produces: a steady trickle of low-severity
# PUP/adware detections that were prevented, threats that get mitigated and
# resolved, routine firewall matches, and console operators logging in.
#
# This matters for the same reason it does on the other sources: without it the
# only EDR detections in the dataset would be the attack chain, so the ML jobs
# would have no baseline and every rule would look perfectly precise for the
# wrong reason.
# ==========================================================================

BENIGN_PUP = [
    ("rfusclient.exe", "\\Device\\HarddiskVolume2\\Program Files (x86)\\Remote Utilities - Host",
     "\"C:\\Program Files (x86)\\Remote Utilities - Host\\rfusclient.exe\" /rsession"),
    ("SearchProtect.exe", "\\Device\\HarddiskVolume2\\Program Files (x86)\\SearchProtect",
     "\"C:\\Program Files (x86)\\SearchProtect\\SearchProtect.exe\" -install"),
    ("OpenCandy.dll", "\\Device\\HarddiskVolume2\\Users\\Public\\Downloads",
     "rundll32.exe OpenCandy.dll,Install"),
    ("driverbooster.exe", "\\Device\\HarddiskVolume2\\Program Files (x86)\\IObit",
     "\"C:\\Program Files (x86)\\IObit\\driverbooster.exe\" /silent"),
]

BENIGN_S1_THREATS = [
    ("setup_bundle.exe", "C:\\Users\\Public\\Downloads\\setup_bundle.exe", "PUA"),
    ("toolbar_installer.exe", "C:\\Users\\Public\\Downloads\\toolbar_installer.exe", "PUA"),
    ("keygen.exe", "C:\\Users\\Public\\Downloads\\keygen.exe", "Trojan"),
    ("update_helper.exe", "C:\\ProgramData\\UpdateHelper\\update_helper.exe", "Downloader"),
]

FIREWALL_RULES = [
    ("Outbound HTTPS Allow", "Web Rules", "1", "443"),
    ("Outbound DNS Allow", "Core Rules", "1", "53"),
    ("Inbound SMB Block & Log Private", "SMB Rules", "2", "445"),
    ("Outbound SMTP Block", "Mail Rules", "2", "25"),
]


def baseline_crowdstrike(day_start: datetime, detections: int,
                         firewall: int, console: int) -> list[str]:
    out: list[str] = []
    for ts in spread_over_day(day_start, detections):
        host = random.choice(ALL_HOSTS)
        user = random.choice(NORMAL_USERS)
        name, path, cmd = random.choice(BENIGN_PUP)
        out.append(cs_detection(
            ts, host, user, name, path, cmd,
            parent_name="explorer.exe",
            parent_path="\\Device\\HarddiskVolume2\\Windows",
            parent_cmdline="C:\\Windows\\Explorer.EXE",
            severity_name=random.choice(["Informational", "Low", "Low"]),
            tactic="Malware", technique="PUP", detect_name="NGAV",
            description="This file is classified as Adware/PUP based on its SHA256 hash.",
            disposition="prevented"))

    for ts in spread_over_day(day_start, firewall):
        rule_name, rule_group, action, port = random.choice(FIREWALL_RULES)
        out.append(cs_firewall(
            ts, random.choice(ALL_HOSTS), internal_ip(),
            str(random.randint(49152, 65535)),
            "203.0.113.%d" % random.randint(1, 254) if action == "1" else internal_ip(),
            port, rule_name, rule_group, action,
            "C:\\Program Files\\Internet Explorer\\iexplore.exe", "iexplore.exe"))

    for ts in spread_over_day(day_start, console):
        admin = random.choice(CONSOLE_ADMINS)
        if random.random() < 0.15:
            out.append(cs_auth_activity(ts, admin, internal_ip(),
                                        "userAuthenticate", success=False))
        else:
            out.append(cs_auth_activity(ts, admin, internal_ip(),
                                        "userAuthenticate", success=True))
    return out


def baseline_sentinelone(day_start: datetime, threats: int,
                         alerts: int) -> tuple[list[str], list[str]]:
    thr: list[str] = []
    alr: list[str] = []
    for ts in spread_over_day(day_start, threats):
        name, path, classification = random.choice(BENIGN_S1_THREATS)
        thr.append(s1_threat(
            ts, random.choice(ALL_HOSTS), name, path, classification,
            random.choice(NORMAL_USERS),
            mitigation_status="mitigated",
            analyst_verdict=random.choice(["undefined", "true_positive"]),
            incident_status="resolved"))
    for ts in spread_over_day(day_start, alerts):
        alr.append(s1_alert(
            ts, random.choice(WORKSTATIONS),
            rule_name="Office spawning script interpreter",
            rule_description="Detects an Office application launching a script host.",
            severity="Low", user=random.choice(NORMAL_USERS),
            src_proc_name="wscript.exe",
            src_proc_cmdline="wscript.exe C:\\Users\\Public\\macro_helper.vbs",
            src_proc_path="C:\\Windows\\System32\\wscript.exe",
            parent_name="EXCEL.EXE",
            parent_cmdline="\"C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE\"",
            parent_path="C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE",
            indicator_name="ScriptHostFromOffice",
            indicator_category="General",
            indicator_description="A script interpreter was started by an Office process."))
    return thr, alr


# ==========================================================================
# ATTACK CHAIN
# --------------------------------------------------------------------------
# The endpoint view of the same incident the other generators describe. The
# perimeter sources show the break-in, the Windows Security log shows the
# domain activity, and these two EDR products show what actually ran on the
# hosts in between -- same hosts, same users, same attacker IPs, so Attack
# Discovery can join all five sources.
# ==========================================================================

def attack_chain(start_ts: datetime, attacker_ip: str,
                 backdoor_account: str = "svc-helpdesk"
                 ) -> tuple[list[str], list[str], list[str]]:
    """Return (crowdstrike_events, s1_threats, s1_alerts)."""
    cs: list[str] = []
    s1t: list[str] = []
    s1a: list[str] = []
    t = start_ts

    # --- 1. Web shell spawns a shell under the IIS worker (T1505.003) ------
    # The same w3wp.exe parent that shows up in Windows event 4688.
    t += timedelta(seconds=random.randint(5, 25))
    cs.append(cs_detection(
        t, WEB_HOST, "svc-iis", "cmd.exe",
        "\\Device\\HarddiskVolume2\\Windows\\System32",
        "cmd.exe /c whoami /all",
        parent_name="w3wp.exe",
        parent_path="\\Device\\HarddiskVolume2\\Windows\\System32\\inetsrv",
        parent_cmdline="c:\\windows\\system32\\inetsrv\\w3wp.exe -ap \"DefaultAppPool\"",
        severity_name="High", tactic="Execution", technique="Malicious Activity",
        detect_name="Suspicious Activity",
        description="A web server worker process launched a command interpreter. "
                    "This is a common web shell pattern.",
        disposition="detected", objective="Follow Through",
        grandparent_name="svchost.exe"))

    # --- 2. Discovery from the same parent (T1087) -------------------------
    for cmd in ("cmd.exe /c net group \"Domain Admins\" /domain",
                "nltest.exe /domain_trusts /all_trusts"):
        t += timedelta(seconds=random.randint(5, 30))
        exe = cmd.split(" ", 1)[0]
        cs.append(cs_detection(
            t, WEB_HOST, "svc-iis", exe,
            "\\Device\\HarddiskVolume2\\Windows\\System32", cmd,
            parent_name="w3wp.exe",
            parent_path="\\Device\\HarddiskVolume2\\Windows\\System32\\inetsrv",
            parent_cmdline="c:\\windows\\system32\\inetsrv\\w3wp.exe -ap \"DefaultAppPool\"",
            severity_name="Medium", tactic="Execution",
            technique="Malicious Activity", detect_name="Attacker Methodology",
            description="Domain enumeration utility executed from a web server "
                        "worker process.",
            disposition="detected", objective="Follow Through"))

    # --- 3. Credential dumping tool dropped (T1003) ------------------------
    t += timedelta(minutes=random.randint(1, 4))
    s1t.append(s1_threat(
        t, WEB_HOST, "sekurlsa.exe", "C:\\Windows\\Temp\\sekurlsa.exe",
        "Malware", "svc-iis",
        mitigation_status="not_mitigated",
        analyst_verdict="true_positive",
        incident_status="unresolved",
        detection_type="dynamic",
        initiated_by="agent_policy",
        process_cmdline="sekurlsa.exe logonpasswords"))

    t += timedelta(seconds=random.randint(10, 60))
    cs.append(cs_detection(
        t, WEB_HOST, "svc-iis", "sekurlsa.exe", "\\Device\\HarddiskVolume2\\Windows\\Temp",
        "C:\\Windows\\Temp\\sekurlsa.exe logonpasswords",
        parent_name="cmd.exe",
        parent_path="\\Device\\HarddiskVolume2\\Windows\\System32",
        parent_cmdline="cmd.exe /c C:\\Windows\\Temp\\sekurlsa.exe logonpasswords",
        severity_name="Critical", tactic="Malware", technique="Malicious File",
        detect_name="Known Malware",
        description="A credential theft tool was executed. Credentials on this "
                    "host should be considered compromised.",
        disposition="would_block", objective="KeepAccess"))

    # --- 4. Encoded PowerShell caught by a STAR custom rule (T1027) --------
    t += timedelta(seconds=random.randint(20, 120))
    s1a.append(s1_alert(
        t, WEB_HOST,
        rule_name="Encoded PowerShell from web server worker",
        rule_description="PowerShell launched with -EncodedCommand by a process "
                         "descended from the IIS worker process.",
        severity="High", user="svc-iis",
        src_proc_name="powershell.exe",
        src_proc_cmdline="powershell.exe -NoProfile -ExecutionPolicy Bypass "
                         "-EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
        src_proc_path="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        parent_name="w3wp.exe",
        parent_cmdline="c:\\windows\\system32\\inetsrv\\w3wp.exe -ap \"DefaultAppPool\"",
        parent_path="C:\\Windows\\System32\\inetsrv\\w3wp.exe",
        indicator_name="EncodedCommandExecution",
        indicator_category="Defense Evasion",
        indicator_description="PowerShell was started with an encoded command line."))

    # --- 5. C2 beacon leaving the network (T1071) --------------------------
    for _ in range(random.randint(3, 6)):
        t += timedelta(seconds=random.randint(30, 240))
        cs.append(cs_firewall(
            t, WEB_HOST, WEB_IP, str(random.randint(49152, 65535)),
            attacker_ip, "443",
            rule_name="Outbound HTTPS Allow", rule_group="Web Rules",
            rule_action="1",
            image_file="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            cmdline="powershell.exe", direction="0"))

    # --- 6. Persistence: service installed from a writable directory -------
    t += timedelta(minutes=random.randint(1, 5))
    cs.append(cs_detection(
        t, WEB_HOST, backdoor_account, "svchost32.exe",
        "\\Device\\HarddiskVolume2\\Windows\\Temp",
        "C:\\Windows\\Temp\\svchost32.exe -k netsvcs",
        parent_name="services.exe",
        parent_path="\\Device\\HarddiskVolume2\\Windows\\System32",
        parent_cmdline="C:\\Windows\\system32\\services.exe",
        severity_name="High", tactic="Malware", technique="Masquerading",
        detect_name="Attacker Methodology",
        description="A service binary in a user-writable directory uses the name "
                    "of a Windows system process.",
        disposition="detected", objective="KeepAccess"))

    # --- 7. Anti-forensics: event log cleared (T1070.001) ------------------
    t += timedelta(seconds=random.randint(30, 180))
    cs.append(cs_detection(
        t, WEB_HOST, backdoor_account, "wevtutil.exe",
        "\\Device\\HarddiskVolume2\\Windows\\System32",
        "\"C:\\Windows\\system32\\wevtutil.exe\" cl Security",
        parent_name="cmd.exe",
        parent_path="\\Device\\HarddiskVolume2\\Windows\\System32",
        parent_cmdline="cmd.exe /c wevtutil cl Security",
        severity_name="High", tactic="Defense Evasion",
        technique="Indicator of Attack", detect_name="Suspicious Activity",
        description="The Windows Security event log was cleared.",
        disposition="detected", objective="Follow Through"))

    # --- 8. Lateral movement to the DC ------------------------------------
    t += timedelta(minutes=random.randint(1, 6))
    s1a.append(s1_alert(
        t, DC_HOST,
        rule_name="Remote service creation over SMB",
        rule_description="A service was created remotely through the service "
                         "control manager, a common lateral movement technique.",
        severity="Critical", user="svc-sql",
        src_proc_name="services.exe",
        src_proc_cmdline="C:\\Windows\\system32\\services.exe",
        src_proc_path="C:\\Windows\\System32\\services.exe",
        parent_name="wininit.exe",
        parent_cmdline="wininit.exe",
        parent_path="C:\\Windows\\System32\\wininit.exe",
        tgt_proc_name="svchost32.exe",
        tgt_proc_cmdline="C:\\Windows\\Temp\\svchost32.exe -k netsvcs",
        indicator_name="RemoteServiceCreation",
        indicator_category="Lateral Movement",
        indicator_description="Service created by a remote session.",
        src_ip=WEB_IP))

    # --- 8b. Brute force against the Falcon console (T1110) ---------------
    # How the console access in the next stage was obtained. Every attempt
    # comes from the SAME source, which is what separates it from the admins
    # who mistype their own password from their own workstations.
    t += timedelta(minutes=random.randint(1, 4))
    for admin in CONSOLE_ADMINS + ["admin@corp.example", "falconadmin@corp.example",
                                   "soc@corp.example"]:
        t += timedelta(seconds=random.randint(3, 20))
        cs.append(cs_auth_activity(t, admin, attacker_ip,
                                   "userAuthenticate", success=False))
    t += timedelta(seconds=random.randint(3, 20))
    cs.append(cs_auth_activity(t, CONSOLE_ADMINS[0], attacker_ip,
                               "userAuthenticate", success=True))

    # --- 9. A detection is edited from the attacker's address (T1562) ------
    # Whether this is stolen console access or a rushed analyst, a
    # `detection_update` arriving from an external address minutes after a
    # critical detection fired is worth alerting on either way.
    #
    # Only the `detection_id` audit key is emitted. CrowdStrike's Attributes /
    # AuditKeyValues are a free-form bag whose keys vary per operation, and
    # `detection_id` is the only key the official corpus pins down for
    # detection_update -- so no other key name is invented here.
    t += timedelta(minutes=random.randint(2, 10))
    cs.append(cs_user_activity(
        t, CONSOLE_ADMINS[0], attacker_ip,
        operation="detection_update", service="detections",
        audit_kv=[{
            "Key": "detection_id",
            "ValueString": "ldt:%s:%d" % (_hex(32), random.randint(10**10, 10**11)),
        }]))

    # --- 10. CrowdScore incident tying the hosts together -----------------
    t += timedelta(minutes=random.randint(1, 5))
    cs.append(cs_incident(
        start_ts, t, host_id=_hex(32),
        lm_host_ids=[_hex(32), _hex(32)],
        fine_score=round(random.uniform(0.7, 0.99), 2),
        state="open", lateral_movement=1,
        user_id=CONSOLE_ADMINS[0]))

    return cs, s1t, s1a


# ==========================================================================
# Shipping
# ==========================================================================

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


def raw_docs(lines: list[str], timestamp_now: str) -> list[Doc]:
    """Wrap each native JSON payload as a bulk document. Both integrations read
    the raw payload from `message`, then overwrite @timestamp from the parsed
    event."""
    return [{
        "@timestamp": timestamp_now,
        "message": line,
        "tags": [LAB_TAG, SIM_TAG],
        "labels": {"sim_run_id": SIM_RUN_ID, "lab_tag": LAB_TAG},
    } for line in lines]


def write_lines(path: str, lines: list[str], label: str) -> None:
    p = Path(path)
    if str(p.parent) not in ("", "."):
        p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8") as f:
        for line in lines:
            f.write(line + "\n")
    print("[+] Wrote %d %s records to %s" % (len(lines), label, p))


# ==========================================================================
# CLI
# ==========================================================================

def main() -> None:
    ap = argparse.ArgumentParser(
        description="SentinelOne and CrowdStrike Falcon log generator in native "
                    "formats, parsed by the official Elastic integration pipelines")

    ap.add_argument("--days-back", type=int, default=5,
                    help="Days of baseline history to generate (ML job training data)")
    ap.add_argument("--cs-detections-per-day", type=int, default=25,
                    help="Benign CrowdStrike PUP/adware detections per day")
    ap.add_argument("--cs-firewall-per-day", type=int, default=60,
                    help="CrowdStrike firewall rule matches per day")
    ap.add_argument("--cs-console-per-day", type=int, default=15,
                    help="CrowdStrike console authentication events per day")
    ap.add_argument("--s1-threats-per-day", type=int, default=15,
                    help="Benign SentinelOne threats (mitigated) per day")
    ap.add_argument("--s1-alerts-per-day", type=int, default=10,
                    help="Low-severity SentinelOne STAR alerts per day")

    ap.add_argument("--attack-instances", type=int, default=1)
    ap.add_argument("--attack-minutes-ago", type=int, default=3,
                    help="How many minutes before now the attack chain is placed "
                         "(default 3, inside the rule window 'from: now-10m')")
    ap.add_argument("--attack-spread", choices=["recent", "scattered"],
                    default="recent",
                    help="'recent': close to now, so scheduled rules fire. "
                         "'scattered': spread across --days-back, giving a richer "
                         "ML baseline but NOT firing scheduled rules.")

    ap.add_argument("--skip-baseline", action="store_true")
    ap.add_argument("--skip-attack", action="store_true")
    ap.add_argument("--skip-crowdstrike", action="store_true")
    ap.add_argument("--skip-sentinelone", action="store_true")

    ap.add_argument("--push", action="store_true")
    ap.add_argument("--es-host")
    ap.add_argument("--es-api-key")
    ap.add_argument("--es-user")
    ap.add_argument("--es-pass")
    ap.add_argument("--namespace", default="seclab")
    ap.add_argument("--no-verify-tls", action="store_true")
    ap.add_argument("--batch-size", type=int, default=500)

    ap.add_argument("--crowdstrike-file", help="Write CrowdStrike events to a file")
    ap.add_argument("--s1-threat-file", help="Write SentinelOne threats to a file")
    ap.add_argument("--s1-alert-file", help="Write SentinelOne alerts to a file")
    ap.add_argument("--dry-run", action="store_true",
                    help="Print a sample of each record type, then stop")
    ap.add_argument("--seed", type=int, default=None)

    args = ap.parse_args()
    if args.seed is not None:
        random.seed(args.seed)

    now = datetime.now(timezone.utc)
    cs_events: list[str] = []
    s1_threats: list[str] = []
    s1_alerts: list[str] = []

    if not args.skip_baseline:
        for d in range(args.days_back, 0, -1):
            day = (now - timedelta(days=d)).replace(hour=0, minute=0, second=0,
                                                    microsecond=0)
            if not args.skip_crowdstrike:
                cs_events += baseline_crowdstrike(
                    day, args.cs_detections_per_day, args.cs_firewall_per_day,
                    args.cs_console_per_day)
            if not args.skip_sentinelone:
                t, a = baseline_sentinelone(day, args.s1_threats_per_day,
                                            args.s1_alerts_per_day)
                s1_threats += t
                s1_alerts += a
        print("[i] Baseline over %d day(s): crowdstrike=%d s1_threats=%d s1_alerts=%d" %
              (args.days_back, len(cs_events), len(s1_threats), len(s1_alerts)))

    if not args.skip_attack:
        n_cs = n_t = n_a = 0
        used: list[str] = []
        for i in range(args.attack_instances):
            if args.attack_spread == "scattered" and args.days_back > 0:
                start = now - timedelta(days=random.uniform(0.5, args.days_back))
            else:
                start = (now - timedelta(minutes=args.attack_minutes_ago)
                         - timedelta(minutes=i * 12))
            aip = ATTACKER_IPS[i % len(ATTACKER_IPS)]
            used.append(aip)
            c, t, a = attack_chain(
                start, aip,
                backdoor_account="svc-helpdesk" + (str(i) if i else ""))
            if not args.skip_crowdstrike:
                cs_events += c
                n_cs += len(c)
            if not args.skip_sentinelone:
                s1_threats += t
                s1_alerts += a
                n_t += len(t)
                n_a += len(a)
        print("[i] Attack chain x%d (%s): crowdstrike=%d s1_threats=%d s1_alerts=%d" %
              (args.attack_instances, args.attack_spread, n_cs, n_t, n_a))
        print("[i] attacker_ip: %s" % ", ".join(used))

    total = len(cs_events) + len(s1_threats) + len(s1_alerts)
    print("[i] Total: %d records | %s" % (total, SIM_TAG))

    if args.dry_run:
        def show(label: str, lines: list[str], n: int = 1) -> None:
            print("\n" + "=" * 72)
            print("%s  (%d records)" % (label, len(lines)))
            print("=" * 72)
            for line in lines[:n]:
                print(json.dumps(json.loads(line), indent=2)[:2600])
        show("CROWDSTRIKE -> logs-crowdstrike.falcon-" + args.namespace, cs_events)
        # show one detection specifically, so the severity fields are visible
        det = [m for m in cs_events if "EppDetectionSummaryEvent" in m]
        if det:
            print("\n--- EppDetectionSummaryEvent sample ---")
            print(json.dumps(json.loads(det[-1]), indent=2)[:2200])
        show("SENTINELONE THREAT -> logs-sentinel_one.threat-" + args.namespace,
             s1_threats)
        show("SENTINELONE ALERT -> logs-sentinel_one.alert-" + args.namespace,
             s1_alerts)
        return

    if args.crowdstrike_file and cs_events:
        write_lines(args.crowdstrike_file, cs_events, "CrowdStrike")
    if args.s1_threat_file and s1_threats:
        write_lines(args.s1_threat_file, s1_threats, "SentinelOne threat")
    if args.s1_alert_file and s1_alerts:
        write_lines(args.s1_alert_file, s1_alerts, "SentinelOne alert")

    if args.push:
        if not args.es_host:
            raise SystemExit("--push requires --es-host")
        ns = args.namespace
        ts_now = now.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        print("[i] Pushing to %s (namespace=%s)" % (args.es_host, ns))
        batches: list[tuple[str, list[Doc]]] = []
        if cs_events:
            batches.append(("logs-crowdstrike.falcon-" + ns,
                            raw_docs(cs_events, ts_now)))
        if s1_threats:
            batches.append(("logs-sentinel_one.threat-" + ns,
                            raw_docs(s1_threats, ts_now)))
        if s1_alerts:
            batches.append(("logs-sentinel_one.alert-" + ns,
                            raw_docs(s1_alerts, ts_now)))
        bulk_push(batches, args.es_host, args.es_api_key, args.es_user,
                  args.es_pass, verify_tls=not args.no_verify_tls,
                  batch_size=args.batch_size)
        print("[+] Filter this run in Discover:   tags: \"" + SIM_TAG + "\"")
        print("[+] Filter every lab run:          tags: \"" + LAB_TAG + "\"")
    else:
        print("[i] --push not set, nothing was sent to Elasticsearch.")


if __name__ == "__main__":
    main()
