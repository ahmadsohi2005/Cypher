import json
import ipaddress
import re
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus


WEB_PATTERNS = {
    "SQL Injection (SQLi)": re.compile(
        r"(?:\bunion\s+(?:all\s+)?select\b|\b(?:or|and)\s+"
        r"(?:['\"]?\w+['\"]?\s*=\s*['\"]?\w+|\d+\s*=\s*\d+)|"
        r"\b(?:sleep|benchmark)\s*\(|;\s*(?:drop|delete|update|insert)\s+"
        r"\b|(?:--|#)\s*$)",
        re.IGNORECASE,
    ),
    "Cross-Site Scripting (XSS)": re.compile(
        r"(?:<\s*script\b|javascript\s*:|\bon(?:error|load)\s*=|"
        r"\beval\s*\(|<\s*svg\b[^>]*\bonload\s*=)",
        re.IGNORECASE,
    ),
    "Path Traversal / LFI": re.compile(
        r"(?:\.\.(?:[/\\]|%2f|%5c)|/etc/passwd|/proc/self|"
        r"(?:boot|win)\.ini|%2e%2e)",
        re.IGNORECASE,
    ),
    "Automated Scanner Activity": re.compile(
        r"\b(?:nikto|sqlmap|gobuster|dirbuster|acunetix|wpscan|masscan)\b",
        re.IGNORECASE,
    ),
    "Sensitive File Probing": re.compile(
        r"(?:/(?:\.env|\.git(?:/|$)|wp-config\.php|\.htaccess|"
        r"backup\.sql|phpinfo\.php|shell\.php)(?:[/?\s]|$))",
        re.IGNORECASE,
    ),
}

AUTH_PATTERNS = {
    "SSH Failed Login": re.compile(
        r"Failed password for (?:invalid user )?(?P<user>\S+) "
        r"from (?P<ip>[0-9a-fA-F:.]+) port \d+",
        re.IGNORECASE,
    ),
    "SSH Accepted Login": re.compile(
        r"Accepted (?:password|publickey) for (?P<user>\S+) "
        r"from (?P<ip>[0-9a-fA-F:.]+) port \d+",
        re.IGNORECASE,
    ),
    "SSH Invalid User Probing": re.compile(
        r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)",
        re.IGNORECASE,
    ),
    "Sudo Command Execution": re.compile(
        r"sudo:\s+(?P<user>\S+) : TTY=\S+ ; PWD=.*? ; USER=(?P<target_user>\S+) ; COMMAND=(?P<cmd>.*)",
        re.IGNORECASE,
    ),
}

WINDOWS_EVENT_RULES = {
    "4625": ("Windows Logon Failure (Event 4625)", "Windows Authentication", "High"),
    "1102": ("Windows Security Log Cleared (Event 1102/104)", "Windows Audit", "Critical"),
    "104": ("Windows Security Log Cleared (Event 1102/104)", "Windows Audit", "Critical"),
    "7045": ("Windows New Service Installed (Event 7045)", "Windows System", "High"),
    "4697": ("Windows New Service Installed (Event 4697)", "Windows System", "High"),
    "4720": ("Windows User Account Created (Event 4720)", "Windows Account Management", "High"),
    "4728": ("Windows Admin Group Modification (Event 4728/4732/4756)", "Windows Account Management", "Critical"),
    "4732": ("Windows Admin Group Modification (Event 4728/4732/4756)", "Windows Account Management", "Critical"),
    "4756": ("Windows Admin Group Modification (Event 4728/4732/4756)", "Windows Account Management", "Critical"),
    "4688": ("Windows Suspicious Process Execution (Event 4688)", "Windows Process", "High"),
    "4104": ("Suspicious PowerShell Script Block (Event 4104)", "Windows PowerShell", "High"),
    "4719": ("Windows Audit Policy Changed (Event 4719)", "Windows Audit", "High"),
    "4698": ("Windows Scheduled Task Created (Event 4698)", "Windows Persistence", "High"),
    "4740": ("Windows Account Locked Out (Event 4740)", "Windows Authentication", "Medium"),
}

WINDOWS_TEXT_RULES = {
    "Windows Logon Failure (Event 4625)": re.compile(
        r"(?:An account failed to log on|Audit Failure.{0,80}\bLogon\b)",
        re.IGNORECASE,
    ),
    "Windows Security Log Cleared (Event 1102/104)": re.compile(
        r"(?:The audit log was cleared|The system log file was cleared|"
        r"\b(?:security|system)\s+log\s+(?:was\s+)?cleared\b)",
        re.IGNORECASE,
    ),
    "Windows New Service Installed (Event 7045)": re.compile(
        r"(?:A service was installed in the system|Service Creation:\s*\S+)",
        re.IGNORECASE,
    ),
    "Windows User Account Created (Event 4720)": re.compile(
        r"A user account was created",
        re.IGNORECASE,
    ),
    "Windows Admin Group Modification (Event 4728/4732/4756)": re.compile(
        r"A member was added to a security-enabled "
        r"(?:global|local|universal) group",
        re.IGNORECASE,
    ),
}

SUSPICIOUS_PROCESS = re.compile(
    r"(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|mimikatz|"
    r"rundll32(?:\.exe)?|regsvr32(?:\.exe)?|mshta(?:\.exe)?|"
    r"certutil(?:\.exe)?|bitsadmin(?:\.exe)?|psexec(?:\.exe)?|"
    r"vssadmin(?:\.exe)?|wmic(?:\.exe)?\s+process)",
    re.IGNORECASE,
)
SUSPICIOUS_SCRIPT = re.compile(
    r"(?:-enc(?:odedcommand)?\b|frombase64string|downloadstring|"
    r"invoke-expression|invoke-webrequest|iex\s*\(|"
    r"new-object\s+net\.webclient|bitsadmin\s+/transfer)",
    re.IGNORECASE,
)

APACHE_REGEX = re.compile(
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+'
    # Request targets may contain literal spaces (e.g. SQLi/XSS payloads),
    # so match up to the HTTP version instead of a single non-whitespace token.
    r'"(?P<method>[A-Z]+)\s+(?P<path>(?:[^"\\]|\\.)*?)\s+HTTP/[0-9.]+"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)\s+"(?P<referrer>[^"]*)"'
    r'\s+"(?P<user_agent>[^"]*)"'
)

EVENT_ID_REGEX = re.compile(
    r"(?:\bEvent\s*ID|\bEventID|\bevent\.code)\s*[:=]?\s*[\"']?(\d+)",
    re.IGNORECASE,
)
IPV4_OR_IPV6 = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"(?:\d{1,3}\.){3}\d{1,3}|"
    r"(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}"
    r")(?![A-Za-z0-9])"
)
SOURCE_IP_PATTERNS = (
    re.compile(r"\bSRC(?:_IP)?\s*=\s*[\"']?(?P<ip>\S+)", re.IGNORECASE),
    re.compile(
        r"\b(?:Source(?:\s+Network)?\s+(?:Address|IP)|src_ip)\s*[:=]\s*"
        r"[\"']?(?P<ip>[0-9a-fA-F:.]+)",
        re.IGNORECASE,
    ),
    re.compile(r"\bfrom\s+(?P<ip>[0-9a-fA-F:.]+)\s+port\b", re.IGNORECASE),
)
DESTINATION_IP_PATTERNS = (
    re.compile(r"\bDST(?:_IP)?\s*=\s*[\"']?(?P<ip>\S+)", re.IGNORECASE),
    re.compile(
        r"\b(?:Destination(?:\s+Network)?\s+(?:Address|IP)|dst_ip)\s*[:=]\s*"
        r"[\"']?(?P<ip>[0-9a-fA-F:.]+)",
        re.IGNORECASE,
    ),
)
USER_FIELD_REGEX = re.compile(
    r"(?<![A-Za-z0-9_])(?:Target\s*User\s*Name|Subject\s*User\s*Name|"
    r"TargetUserName|SubjectUserName|Account\s*Name|User\s*Name|User)"
    r"\s*[:=]\s*[\"']?([^,;\t\r\n\"']+)",
    re.IGNORECASE,
)
KEY_VALUE_REGEX = re.compile(
    r"""(?P<key>[A-Za-z_@][A-Za-z0-9_.@-]*)\s*=\s*(?:"(?P<double>[^"]*)"|'(?P<single>[^']*)'|(?P<bare>[^\s,;]+))"""
)
APP_LOG_LEVEL_REGEX = re.compile(
    r"^(?:\S+\s+){0,4}\[?(?P<level>FATAL|CRITICAL|ERROR|SEVERE)\]?(?=\s|:|\])",
    re.IGNORECASE,
)
APP_AUTH_FAILURE_REGEX = re.compile(
    r"\b(?:auth(?:entication)?|login|logon)[\s_.:-]*"
    r"(?:failed|failure|denied|invalid|error)\b|"
    r"\b(?:failed|failure|denied|invalid|error)[\s_.:-]*"
    r"(?:auth(?:entication)?|login|logon)\b",
    re.IGNORECASE,
)
APP_RUNTIME_ERROR_REGEX = re.compile(
    r"\b(?:uncaught|unhandled)\s+(?:exception|error)\b|"
    r"\b(?:traceback|stack trace|panic:|outofmemoryerror|out of memory)\b|"
    r"\b(?:database|db)\s+(?:connection|connectivity)\s+"
    r"(?:error|failed|failure)\b",
    re.IGNORECASE,
)
FIREWALL_ACTION_REGEX = re.compile(
    r"\b(?:UFW\s+BLOCK|BLOCK(?:ED)?|DROP|DENY|REJECT|FIREWALL_BLOCKED)\b",
    re.IGNORECASE,
)

DETECTION_EXPLANATIONS = {
    "SQL Injection (SQLi)": "The event contains SQL injection markers such as UNION SELECT or a SQL control expression.",
    "Cross-Site Scripting (XSS)": "The event contains script execution markers such as a script tag or an inline event handler.",
    "Path Traversal / LFI": "The event contains path traversal markers or references to sensitive local files.",
    "Automated Scanner Activity": "The event identifies a commonly used web scanning tool in its request or user agent.",
    "Sensitive File Probing": "The request targets a commonly sensitive file or repository path.",
    "SSH Failed Login": "The event records an unsuccessful SSH authentication attempt.",
    "SSH Accepted Login": "The event records a successful SSH authentication attempt.",
    "SSH Invalid User Probing": "The event records an SSH authentication attempt for an invalid account.",
    "Sudo Command Execution": "The event records a command executed through sudo.",
    "Application Authentication Failure": "The application recorded a failed, denied, or invalid authentication attempt.",
    "Application Error": "The application log reports an error-level event or an unhandled runtime failure.",
    "Windows Logon Failure (Event 4625)": "Windows Event 4625 records an unsuccessful logon attempt.",
    "Windows Security Log Cleared (Event 1102/104)": "The event indicates that a Windows audit or system log was cleared.",
    "Windows New Service Installed (Event 7045)": "The event indicates that a new Windows service was installed.",
    "Windows User Account Created (Event 4720)": "The event indicates that a Windows user account was created.",
    "Windows Admin Group Modification (Event 4728/4732/4756)": "The event indicates that an account was added to a security-enabled group.",
    "Windows Suspicious Process Execution (Event 4688)": "The event records process creation matching a suspicious process pattern.",
    "Suspicious PowerShell Script Block (Event 4104)": "The event contains PowerShell script markers associated with encoded or dynamic execution.",
    "Windows Audit Policy Changed (Event 4719)": "The event indicates that the Windows audit policy changed.",
    "Windows Scheduled Task Created (Event 4698)": "The event indicates that a scheduled task was created.",
    "Windows Account Locked Out (Event 4740)": "The event indicates that a Windows account was locked out.",
    "Firewall Traffic Blocked": "The event records a firewall block, drop, deny, or reject action.",
}

MITRE_TECHNIQUES = {
    "Automated Scanner Activity": {"id": "T1595", "name": "Active Scanning"},
    "SSH Failed Login": {"id": "T1110", "name": "Brute Force"},
    "SSH Invalid User Probing": {"id": "T1110", "name": "Brute Force"},
    "Windows Logon Failure (Event 4625)": {"id": "T1110", "name": "Brute Force"},
    "Windows Security Log Cleared (Event 1102/104)": {
        "id": "T1070.001",
        "name": "Clear Windows Event Logs",
    },
    "Windows New Service Installed (Event 7045)": {
        "id": "T1543.003",
        "name": "Windows Service",
    },
    "Windows User Account Created (Event 4720)": {
        "id": "T1136.001",
        "name": "Local Account",
    },
    "Windows Admin Group Modification (Event 4728/4732/4756)": {
        "id": "T1098",
        "name": "Account Manipulation",
    },
    "Suspicious PowerShell Script Block (Event 4104)": {
        "id": "T1059.001",
        "name": "PowerShell",
    },
    "Windows Scheduled Task Created (Event 4698)": {
        "id": "T1053.005",
        "name": "Scheduled Task",
    },
    "Sudo Command Execution": {
        "id": "T1548.003",
        "name": "Sudo and Sudo Caching",
    },
    "Application Authentication Failure": {"id": "T1110", "name": "Brute Force"},
    "Path Traversal / LFI": {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
    },
    "SQL Injection (SQLi)": {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
    },
}


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _string_value(value: Any) -> str | None:
    if value is None or isinstance(value, (dict, list)):
        return None
    text = str(value).strip()
    return text if text else None


def _flatten_json(value: Any, path: tuple[str, ...] = ()) -> dict[str, Any]:
    flattened: dict[str, Any] = {}
    if isinstance(value, dict):
        for key, child in value.items():
            flattened.update(_flatten_json(child, path + (str(key).lower(),)))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            flattened.update(_flatten_json(child, path + (str(index),)))
    else:
        flattened[".".join(path)] = value
        if path:
            flattened.setdefault(path[-1], value)
    return flattened


def _pick(flattened: dict[str, Any], *names: str) -> str | None:
    for name in names:
        value = _string_value(flattened.get(name.lower()))
        if value:
            return value
    return None


def _valid_ip(value: str | None) -> str | None:
    if not value:
        return None
    candidate = value.strip().strip("[](),;\"'")
    if candidate.lower() in {"-", "unknown", "none", "n/a", "127.0.0.1", "::1"}:
        return None
    if candidate.startswith("::ffff:"):
        candidate = candidate[7:]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _ip_from_patterns(
    text: str, patterns: tuple[re.Pattern[str], ...]
) -> str | None:
    for pattern in patterns:
        match = pattern.search(text)
        if match:
            ip = _valid_ip(match.group("ip"))
            if ip:
                return ip
    return None


def _user_from_text(text: str) -> str | None:
    context = re.split(r"\b(?:ProcessCommandLine|CommandLine)\s*[:=]", text, maxsplit=1, flags=re.IGNORECASE)[0]
    match = USER_FIELD_REGEX.search(context)
    if not match:
        return None
    user = match.group(1).strip()
    return user if user.lower() not in {"-", "unknown", "n/a", "system"} else None


def _key_value_fields(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for match in KEY_VALUE_REGEX.finditer(text):
        value = match.group("double") or match.group("single") or match.group("bare")
        if value is not None:
            fields[match.group("key").lower()] = value.strip()
    return fields


def _application_log_level(line: str, fields: dict[str, str]) -> str | None:
    level = fields.get("level") or fields.get("severity")
    if level:
        return level.upper()
    match = APP_LOG_LEVEL_REGEX.search(line)
    return match.group("level").upper() if match else None


def _valid_http_status(value: str | None) -> str | None:
    return value if value and re.fullmatch(r"\d{3}", value) else None


def _normalize_json_record(data: Any, line_number: int, raw_text: str | None = None) -> dict[str, Any]:
    flattened = _flatten_json(data)
    source_ip = _valid_ip(
        _pick(flattened, "source.ip", "source_ip", "src_ip", "src", "ipaddress")
    )
    destination_ip = _valid_ip(
        _pick(flattened, "destination.ip", "destination_ip", "dst_ip", "dst")
    )
    event_id = _pick(flattened, "event.id", "event.code", "eventid", "event_id", "id")
    user = _pick(
        flattened,
        "user.name",
        "user",
        "username",
        "targetusername",
        "subjectusername",
        "accountname",
        "account_name",
    )
    message = _pick(
        flattened,
        "message",
        "event.action",
        "event.original",
        "renderinginfo.message",
        "description",
    )
    provider = _pick(flattened, "provider.name", "provider", "event.provider")
    channel = _pick(flattened, "channel", "log.channel", "event.channel")
    computer = _pick(flattened, "computer", "host.name", "hostname")
    timestamp = _pick(flattened, "timecreated.systemtime", "timestamp", "@timestamp", "time")
    level = _pick(flattened, "log.level", "level", "severity")
    http_status = _valid_http_status(
        _pick(flattened, "http.response.status_code", "http_status", "status_code", "status")
    )

    return {
        "line": line_number,
        "raw": (raw_text or message or json.dumps(data, ensure_ascii=False))[:500],
        "message": message or "",
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "user": user,
        "event_id": event_id,
        "timestamp": timestamp,
        "provider": provider,
        "channel": channel,
        "computer": computer,
        "level": level.upper() if level else None,
        "searchable": " ".join(
            _string_value(value) or "" for value in flattened.values()
        ),
        "http_status": http_status,
    }


def _xml_event_record(event: ET.Element, line_number: int) -> dict[str, Any]:
    system: dict[str, str] = {}
    event_data: dict[str, str] = {}
    message_parts: list[str] = []

    for element in event.iter():
        name = _local_name(element.tag)
        if name == "Provider":
            system["provider"] = element.attrib.get("Name", "")
        elif name == "EventID":
            system["event_id"] = (element.text or "").strip()
        elif name == "TimeCreated":
            system["timestamp"] = element.attrib.get("SystemTime", "")
        elif name in {"Channel", "Computer"}:
            system[name.lower()] = (element.text or "").strip()
        elif name == "Data":
            key = element.attrib.get("Name", "").strip()
            value = (element.text or "").strip()
            if key and value:
                event_data[key.lower()] = value
        elif name == "Message" and element.text:
            message_parts.append(element.text.strip())

    values = {**system, **event_data}
    message = " ".join(message_parts)
    if not message:
        message = " ".join(event_data.values())
    return {
        "line": line_number,
        "raw": (message or ET.tostring(event, encoding="unicode"))[:500],
        "message": message,
        "source_ip": _valid_ip(
            event_data.get("ipaddress")
            or event_data.get("sourceip")
            or event_data.get("source network address")
        ),
        "destination_ip": _valid_ip(
            event_data.get("destinationip")
            or event_data.get("destination network address")
        ),
        "user": (
            event_data.get("targetusername")
            or event_data.get("subjectusername")
            or event_data.get("accountname")
            or event_data.get("username")
            or None
        ),
        "event_id": system.get("event_id") or None,
        "timestamp": system.get("timestamp") or None,
        "provider": system.get("provider") or None,
        "channel": system.get("channel") or None,
        "computer": system.get("computer") or None,
        "searchable": " ".join(values.values()) + " " + message,
    }


def _parse_xml_events(text: str) -> list[dict[str, Any]] | None:
    if not text.lstrip().startswith("<"):
        return None
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None

    event_elements = [
        element for element in root.iter() if _local_name(element.tag) == "Event"
    ]
    if not event_elements:
        return None
    return [
        _xml_event_record(event, index)
        for index, event in enumerate(event_elements, start=1)
    ]


def _normalize_text_record(line: str, line_number: int) -> dict[str, Any]:
    apache_match = APACHE_REGEX.match(line)
    fields = _key_value_fields(line)
    source_ip = _valid_ip(apache_match.group("ip")) if apache_match else None
    if not source_ip:
        source_ip = _ip_from_patterns(line, SOURCE_IP_PATTERNS)
    if not source_ip:
        source_ip = _valid_ip(
            fields.get("source_ip")
            or fields.get("src_ip")
            or fields.get("src")
            or fields.get("client_ip")
            or fields.get("remote_addr")
        )
    destination_ip = _ip_from_patterns(line, DESTINATION_IP_PATTERNS)
    if not destination_ip:
        destination_ip = _valid_ip(
            fields.get("destination_ip")
            or fields.get("dst_ip")
            or fields.get("dst")
            or fields.get("dest_ip")
        )

    event_id_match = EVENT_ID_REGEX.search(line)
    event_id = (
        event_id_match.group(1)
        if event_id_match
        else fields.get("event_id") or fields.get("eventid") or fields.get("event_code")
    )
    user = (
        fields.get("user")
        or fields.get("username")
        or fields.get("account")
        or fields.get("account_name")
        or fields.get("actor")
        or _user_from_text(line)
    )
    for name, pattern in AUTH_PATTERNS.items():
        auth_match = pattern.search(line)
        if auth_match:
            groups = auth_match.groupdict()
            user = groups.get("user") or user
            source_ip = _valid_ip(groups.get("ip")) or source_ip
            break

    provider_match = re.search(r"\bProvider(?:\s+Name)?\s*[:=]\s*([^,;\r\n]+)", line, re.IGNORECASE)
    channel_match = re.search(r"\bChannel\s*[:=]\s*([^,;\r\n]+)", line, re.IGNORECASE)
    computer_match = re.search(r"\bComputer\s*[:=]\s*([^,;\r\n]+)", line, re.IGNORECASE)
    timestamp_match = re.match(
        r"(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?)",
        line,
    )

    return {
        "line": line_number,
        "raw": line[:500],
        "message": line,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "user": user,
        "event_id": event_id,
        "timestamp": (
            timestamp_match.group(1)
            if timestamp_match
            else fields.get("timestamp")
            or fields.get("@timestamp")
            or fields.get("ts")
            or fields.get("time")
        ),
        "provider": (
            provider_match.group(1).strip()
            if provider_match
            else fields.get("provider") or fields.get("service") or fields.get("application")
        ),
        "channel": channel_match.group(1).strip() if channel_match else None,
        "computer": (
            computer_match.group(1).strip()
            if computer_match
            else fields.get("host") or fields.get("hostname") or fields.get("service")
        ),
        "level": _application_log_level(line, fields),
        "searchable": line,
        "http_status": (
            apache_match.group("status")
            if apache_match
            else _valid_http_status(
                fields.get("http_status") or fields.get("status_code") or fields.get("status")
            )
        ),
    }


def _add_detection(
    detections: dict[str, dict[str, str]],
    rule_id: str,
    category: str,
    severity: str,
) -> None:
    detections.setdefault(
        rule_id,
        {"threat": rule_id, "category": category, "severity": severity},
    )


def _detect_record(record: dict[str, Any]) -> list[dict[str, Any]]:
    message = record.get("message") or ""
    searchable = record.get("searchable") or message
    if re.search(r'"\s*(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s', searchable, re.IGNORECASE):
        searchable = unquote_plus(searchable)
    event_id = str(record.get("event_id") or "")
    detections: dict[str, dict[str, str]] = {}

    for name, pattern in WEB_PATTERNS.items():
        if pattern.search(searchable):
            severity = "High" if name in {
                "SQL Injection (SQLi)",
                "Cross-Site Scripting (XSS)",
                "Path Traversal / LFI",
            } else "Medium"
            _add_detection(detections, name, "Web Security", severity)

    for name, pattern in AUTH_PATTERNS.items():
        match = pattern.search(message)
        if match:
            severity = "High" if "Failed" in name or "Invalid" in name else "Medium"
            _add_detection(detections, name, "Linux Authentication", severity)

    has_specific_auth_detection = any(
        threat.startswith(("SSH Failed Login", "SSH Invalid User"))
        for threat in detections
    )
    if APP_AUTH_FAILURE_REGEX.search(searchable) and not has_specific_auth_detection:
        _add_detection(
            detections,
            "Application Authentication Failure",
            "Application Authentication",
            "High",
        )

    if record.get("level") in {"ERROR", "FATAL", "CRITICAL", "SEVERE"} or APP_RUNTIME_ERROR_REGEX.search(searchable):
        _add_detection(
            detections,
            "Application Error",
            "Application Health",
            "Critical" if record.get("level") in {"FATAL", "CRITICAL"} else "Medium",
        )

    event_rule = WINDOWS_EVENT_RULES.get(event_id)
    if event_rule:
        threat, category, severity = event_rule
        if event_id == "4688" and not SUSPICIOUS_PROCESS.search(searchable):
            event_rule = None
        elif event_id == "4104" and not SUSPICIOUS_SCRIPT.search(searchable):
            event_rule = None
        else:
            _add_detection(detections, threat, category, severity)

    for threat, pattern in WINDOWS_TEXT_RULES.items():
        if pattern.search(searchable):
            rule = next(
                (value for value in WINDOWS_EVENT_RULES.values() if value[0] == threat),
                None,
            )
            category, severity = (
                (rule[1], rule[2])
                if rule
                else ("Windows Security", "High")
            )
            _add_detection(detections, threat, category, severity)

    if not event_rule and re.search(r"\b(?:4688|process creation)\b", searchable, re.IGNORECASE):
        if SUSPICIOUS_PROCESS.search(searchable):
            _add_detection(
                detections,
                "Windows Suspicious Process Execution (Event 4688)",
                "Windows Process",
                "High",
            )
    if not event_rule and re.search(r"\b4104\b|Script Block Text", searchable, re.IGNORECASE):
        if SUSPICIOUS_SCRIPT.search(searchable):
            _add_detection(
                detections,
                "Suspicious PowerShell Script Block (Event 4104)",
                "Windows PowerShell",
                "High",
            )

    if FIREWALL_ACTION_REGEX.search(searchable) and (
        record.get("source_ip") or record.get("destination_ip")
    ):
        _add_detection(
            detections,
            "Firewall Traffic Blocked",
            "Network / Firewall",
            "Medium",
        )

    for threat, details in detections.items():
        if (
            threat.startswith("SSH Failed Login")
            or threat.startswith("SSH Invalid User")
            or threat == "Application Authentication Failure"
        ):
            details["failed_auth"] = "true"
        elif event_id == "4625" and threat.startswith("Windows Logon Failure"):
            details["failed_auth"] = "true"
    return [
        {
            "line": record["line"],
            "source_ip": record.get("source_ip"),
            "destination_ip": record.get("destination_ip"),
            "ip": record.get("source_ip") or "Unknown",
            "user": record.get("user"),
            "event_id": record.get("event_id"),
            "timestamp": record.get("timestamp"),
            "provider": record.get("provider"),
            "channel": record.get("channel"),
            "computer": record.get("computer"),
            "asset": (
                record.get("computer")
                or record.get("source_ip")
                or record.get("destination_ip")
                or record.get("user")
            ),
            "direction": (
                "source_to_destination"
                if record.get("source_ip") and record.get("destination_ip")
                else "source_only"
                if record.get("source_ip")
                else "destination_only"
                if record.get("destination_ip")
                else "unknown"
            ),
            "reason": DETECTION_EXPLANATIONS.get(
                threat, f"The event matched the {threat} detection rule."
            ),
            "mitre": MITRE_TECHNIQUES.get(threat),
            **details,
            "raw": record["raw"],
        }
        for threat, details in detections.items()
    ]


def _analyze_records(
    records: list[dict[str, Any]], total_lines: int | None = None
) -> dict[str, Any]:
    status_counter: Counter[str] = Counter()
    source_counter: Counter[str] = Counter()
    destination_counter: Counter[str] = Counter()
    threat_counter: Counter[str] = Counter()
    failed_auth_sources: Counter[str] = Counter()
    flagged_events: list[dict[str, Any]] = []

    for record in records:
        if record.get("http_status"):
            status_counter[record["http_status"]] += 1

        detections = _detect_record(record)
        if not detections:
            continue

        if record.get("source_ip"):
            source_counter[record["source_ip"]] += 1
        if record.get("destination_ip"):
            destination_counter[record["destination_ip"]] += 1

        if any(event.get("failed_auth") for event in detections):
            source_key = record.get("source_ip") or f"User:{record.get('user') or 'Unknown'}"
            failed_auth_sources[source_key] += 1

        for event in detections:
            threat_counter[event["threat"]] += 1
            flagged_events.append(event)

    brute_force_alerts = [
        {
            "ip": source,
            "failed_attempts": count,
            "assessment": f"Potential brute-force or password spray ({count} failed attempts)",
        }
        for source, count in failed_auth_sources.items()
        if count >= 3
    ]

    return {
        "summary": {
            "total_lines": total_lines if total_lines is not None else len(records),
            "total_threats": len(flagged_events),
            "threat_distribution": dict(threat_counter),
            "top_source_ips": [
                {"ip": ip, "count": count} for ip, count in source_counter.most_common(10)
            ],
            "top_destination_ips": [
                {"ip": ip, "count": count}
                for ip, count in destination_counter.most_common(10)
            ],
            "http_status_codes": dict(status_counter),
            "brute_force_alerts": brute_force_alerts,
        },
        "flagged_events": flagged_events[:500],
    }


def parse_and_analyze_logs(log_text: str) -> dict[str, Any]:
    if not log_text:
        return _analyze_records([])

    xml_records = _parse_xml_events(log_text)
    if xml_records is not None:
        return _analyze_records(xml_records)

    lines = log_text.splitlines()
    records: list[dict[str, Any]] = []
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            records.append(_normalize_text_record(line, line_number))
        else:
            if isinstance(parsed, dict):
                records.append(_normalize_json_record(parsed, line_number, line))
            elif isinstance(parsed, list):
                records.extend(
                    _normalize_json_record(item, line_number, line)
                    for item in parsed
                    if isinstance(item, dict)
                )
            else:
                records.append(_normalize_text_record(line, line_number))

    return _analyze_records(records, total_lines=len(lines))


def parse_evtx_file(file_path: str | Path) -> dict[str, Any]:
    try:
        from Evtx.Evtx import Evtx
    except ImportError as error:
        raise RuntimeError("EVTX support is unavailable; install the python-evtx dependency.") from error

    records: list[dict[str, Any]] = []
    with Evtx(str(file_path)) as event_log:
        for index, event_record in enumerate(event_log.records(), start=1):
            xml = event_record.xml()
            try:
                event = ET.fromstring(xml)
            except ET.ParseError:
                records.append(_normalize_text_record(xml, index))
            else:
                records.append(_xml_event_record(event, index))
    return _analyze_records(records)
