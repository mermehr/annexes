"""Read and summarize saved Nmap, enum4linux-ng, and web-enumeration artifacts."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import html
import io
from ipaddress import ip_address
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
import re
import sys
from xml.etree import ElementTree

from annexes.config import safe_recon_name


ANSI_SEQUENCE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")

EXPECTED_SCANS = (
    ("Nmap fullscan", "fullscan.xml"),
    ("Nmap detailed", "detailed.xml"),
    ("Nmap UDP", "udp-100.xml"),
    ("Enum4linux", "enum4linux.json"),
    ("WhatWeb", "whatweb.txt"),
    ("WAFW00F", "wafw00f.txt"),
    ("Gobuster", "gobuster_anx.txt"),
)

NMAP_RAW_FILES = {
    "fullscan.nmap", "fullscan.gnmap",
    "detailed.nmap", "detailed.gnmap",
    "udp-100.nmap", "udp-100.gnmap",
}

SUMMARY_HANDLED_SCRIPTS = {
    "ssl-cert", "ssl-date", "clock-skew",
    "smb-security-mode", "smb2-security-mode", "smb-protocols",
    "smb-os-discovery", "smb2-time",
    "http-server-header", "http-headers",
}


@dataclass
class HostReport:
    label: str
    order: tuple
    summary_items: list[tuple[str, str, str]] = field(default_factory=list)
    ports: list[tuple[tuple, tuple[str, str, str, str, str]]] = field(default_factory=list)
    script_findings: list[tuple[str, str, str, str]] = field(default_factory=list)


@dataclass
class NmapReport:
    path: Path
    complete: bool
    hosts: list[HostReport] = field(default_factory=list)


def strip_ansi(value):
    return ANSI_SEQUENCE.sub("", value)


def display_text(value):
    """Strip ANSI sequences, expand tabs, and escape non-printable control characters."""
    cleaned = strip_ansi(value).expandtabs(4)
    return "".join(char if char.isprintable() else repr(char)[1:-1] for char in cleaned)


def clean_report_lines(text):
    lines = [display_text(line).rstrip() for line in text.splitlines()]
    while lines and not lines[-1]:
        lines.pop()
    return lines


def terminal_supports_color(stream=None):
    target = sys.stdout if stream is None else stream
    return (
        bool(getattr(target, "isatty", lambda: False)())
        and "NO_COLOR" not in os.environ
        and os.environ.get("TERM") != "dumb"
    )


def paint(text, code, *, color):
    if not color or not code:
        return text
    return f"\x1b[{code}m{text}\x1b[0m"


def level_color(level):
    return {
        "ok": "32",
        "warn": "1;33",
        "alert": "1;31",
        "info": "36",
        "dim": "2",
    }.get(level, "")


def print_table(headers, rows, *, color=None, stream=None, cell_stylers=None):
    target = sys.stdout if stream is None else stream
    use_color = terminal_supports_color(target) if color is None else color
    cleaned_rows = [tuple(display_text(value) for value in row) for row in rows]
    widths = [max(len(cell) for cell in column) for column in zip(headers, *cleaned_rows)]
    stylers = cell_stylers or {}

    for index, row in enumerate([headers, *cleaned_rows]):
        cells = [value.ljust(width) for value, width in zip(row, widths)]
        if index == 0:
            if use_color:
                cells = [paint(cell, "1;34", color=True) for cell in cells]
        elif use_color:
            for col_index, styler in stylers.items():
                if code := styler(row[col_index]):
                    cells[col_index] = paint(cells[col_index], code, color=True)
        print("  ".join(cells).rstrip(), file=target)


def host_label(host):
    for kind in ("ipv4", "ipv6"):
        for address in host.findall("address"):
            if address.get("addrtype") == kind and address.get("addr"):
                try:
                    parsed = ip_address(address.get("addr"))
                except ValueError:
                    continue
                return str(parsed), (parsed.version, int(parsed))
    label = next(
        (node.get("name") for node in host.findall("hostnames/hostname") if node.get("name")),
        "Unknown host",
    )
    return label, (0, label)


def script_field(script, *keys):
    def normalize(key):
        return re.sub(r"[^a-z0-9]", "", key.lower())

    wanted = {normalize(key) for key in keys}
    for elem in script.iter("elem"):
        value = (elem.text or "").strip()
        if value and normalize(elem.get("key", "")) in wanted:
            return value
    for line in script.get("output", "").splitlines():
        key, _, value = line.partition(":")
        if value.strip() and normalize(key) in wanted:
            return value.strip()
    return None


def smb_details(script):
    script_id = script.get("id")
    output = script.get("output", "")
    if script_id == "smb-security-mode":
        if signing := script_field(script, "message_signing", "message signing"):
            level = "warn" if "disabled" in signing.lower() else "ok"
            yield "SMB signing (SMB1)", signing, level
    elif script_id == "smb2-security-mode":
        entries = [
            (table.get("key"), (elem.text or "").strip())
            for table in script.findall("table")
            for elem in table.iter("elem")
            if elem.text and elem.text.strip()
        ]
        if entries:
            for dialect, signing in entries:
                lowered = signing.lower()
                level = "warn" if ("disabled" in lowered or "not required" in lowered) else "ok"
                yield f"SMB signing ({dialect or 'SMB2/3'})", signing, level
        elif output.strip():
            yield "SMB signing (SMB2/3)", " ".join(output.split()), "info"
    elif script_id == "smb-protocols":
        dialects = [
            (elem.text or "").strip() for elem in script.findall("table[@key='dialects']/elem")
            if elem.text and elem.text.strip()
        ]
        if not dialects:
            dialects = [line.strip() for line in output.splitlines()
                        if line.strip() and line.strip().lower() != "dialects:"]
        if dialects:
            level = "warn" if any(d.startswith(("1.", "NT LM")) for d in dialects) else "info"
            yield "SMB dialects", ", ".join(dialects), level


def parse_ssl_cert(script, scan_time):
    subject = script_field(script, "commonName")
    subj_table = script.find("table[@key='subject']")
    if subj_table is not None:
        subject = script_field(subj_table, "commonName") or subject

    issuer = None
    issuer_table = script.find("table[@key='issuer']")
    if issuer_table is not None:
        issuer = script_field(issuer_table, "commonName")
        if not issuer:
            parts = [
                f"{e.get('key')}={e.text.strip()}"
                for e in issuer_table.findall("elem") if e.text and e.text.strip()
            ]
            issuer = ", ".join(parts) if parts else None

    san_dns = []
    san_raw = None
    for ext in script.findall("table[@key='extensions']/table"):
        if script_field(ext, "name") == "X509v3 Subject Alternative Name":
            san_raw = script_field(ext, "value")
            break
    if not san_raw:
        for line in script.get("output", "").splitlines():
            if line.strip().startswith("Subject Alternative Name:"):
                san_raw = line.split(":", 1)[1].strip()
                break
    if san_raw:
        for token in san_raw.split(","):
            token = token.strip()
            if token.startswith("DNS:"):
                san_dns.append(token[4:].strip())

    not_before = None
    not_after = None
    validity = script.find("table[@key='validity']")
    if validity is not None:
        not_before = script_field(validity, "notBefore")
        not_after = script_field(validity, "notAfter")

    expired = False
    if not_after:
        try:
            expiry = datetime.fromisoformat(not_after.replace("Z", "+00:00"))
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            expired = expiry < scan_time
        except ValueError:
            pass

    sha256 = script_field(script, "sha256")
    key = sha256 or (subject, issuer, not_after)
    parts = []
    if subject:
        parts.append(f"CN={subject}")
    if issuer:
        parts.append(f"Issuer={issuer}")
    if san_dns:
        parts.append(f"SAN={', '.join(dict.fromkeys(san_dns))}")
    if not_before or not_after:
        span = f"{not_before or '?'}..{not_after or '?'}"
        if expired:
            span += " [EXPIRED]"
        parts.append(f"Valid={span}")
    return key, subject, san_dns, " | ".join(parts), ("warn" if expired else "info")


def add_unique_item(items, seen, label, value, level="info"):
    key = (label, value)
    if value and key not in seen:
        seen[key] = None
        items.append((label, value, level))


def extract_port_script_finding(script):
    script_id = script.get("id", "")
    output = script.get("output", "").strip()
    if script_id in SUMMARY_HANDLED_SCRIPTS or script_id.endswith("-ntlm-info"):
        return None

    if script_id == "http-methods":
        risky = [
            (e.text or "").strip()
            for e in script.findall("table[@key='Potentially risky methods']/elem")
            if e.text and e.text.strip()
        ]
        if not risky:
            match = re.search(r"Potentially risky methods:\s*(.+)", output)
            if match:
                risky = match.group(1).split()
        if risky:
            return f"Potentially risky methods: {', '.join(risky)}", "warn"
        supported = [
            (e.text or "").strip()
            for e in script.findall("table[@key='Supported Methods']/elem")
            if e.text and e.text.strip()
        ]
        interesting = [m for m in supported if m not in {"GET", "HEAD", "POST", "OPTIONS"}]
        if interesting:
            return f"Supported methods: {', '.join(supported)}", "info"
        return None

    if script_id == "http-title":
        if "Did not follow redirect" in output or script_field(script, "redirect_url"):
            return None
        title = script_field(script, "title") or " ".join(output.split())
        if title:
            return f"Title: {title}", "info"
        return None

    if script_id == "http-robots.txt":
        disallowed = [
            line.strip() for line in output.splitlines()
            if line.strip() and not line.strip().lower().startswith("robots.txt")
        ]
        if disallowed:
            return "; ".join(disallowed), "info"
        return None

    if script_id == "ftp-anon":
        if "anonymous ftp login allowed" in output.lower():
            return " ".join(output.split()), "warn"
        return " ".join(output.split()) if output else None, "info"

    if not output:
        return None

    upper = output.upper()
    level = "warn" if ("VULNERABLE" in upper or "vuln" in script_id or script_id in {"http-git", "http-webdav-scan", "http-put"}) else "info"
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    summary = " | ".join(lines[:6])
    if len(lines) > 6:
        summary += f" (+{len(lines) - 6} more lines)"
    return summary, level


def host_details(host, scan_time):
    items = []
    seen = {}
    name_candidates = []

    for node in host.findall("hostnames/hostname"):
        if node.get("name"):
            name_candidates.append(node.get("name"))
    for service in host.findall("ports/port/service"):
        if service.get("hostname"):
            name_candidates.append(service.get("hostname"))

    domains = []
    ad_sites = []
    server_times = []
    ostypes = []
    for port in host.findall("ports/port"):
        endpoint = f"{port.get('portid', '?')}/{port.get('protocol', '?')}"
        service = port.find("service")
        if service is None:
            continue
        if service.get("ostype"):
            ostypes.append(service.get("ostype"))
        extrainfo = service.get("extrainfo") or ""
        if match := re.search(r"Domain:\s*([^,]+)", extrainfo):
            domains.append(match.group(1).strip())
        if match := re.search(r"Site:\s*([^,]+)", extrainfo):
            ad_sites.append(match.group(1).strip())
        if match := re.search(r"server time:\s*([^,]+)", extrainfo, re.IGNORECASE):
            server_times.append(f"{match.group(1).strip()} ({endpoint})")

    certs = {}
    for port in host.findall("ports/port"):
        endpoint = f"{port.get('portid', '?')}/{port.get('protocol', '?')}"
        for script in port.findall("script"):
            if script.get("id") == "ssl-cert":
                key, subject, san_dns, desc, cert_level = parse_ssl_cert(script, scan_time)
                if subject:
                    name_candidates.append(subject)
                name_candidates.extend(san_dns)
                if desc:
                    entry = certs.setdefault(key, {"ports": [], "desc": desc, "level": cert_level})
                    entry["ports"].append(endpoint)

    all_scripts = host.findall("hostscript/script") + host.findall("ports/port/script")
    os_items = []
    smb_items = []
    skew_items = []
    ntlm_items = []

    fingerprint = host.find("os/osmatch")
    if fingerprint is not None and fingerprint.get("name"):
        accuracy = fingerprint.get("accuracy")
        label = f"Nmap OS fingerprint ({accuracy}% accuracy)" if accuracy else "Nmap OS fingerprint"
        os_items.append((label, fingerprint.get("name"), "info"))

    for script in all_scripts:
        script_id = script.get("id", "")
        if script_id == "smb-os-discovery":
            if fqdn := script_field(script, "fqdn"):
                name_candidates.append(fqdn)
            if computer := script_field(script, "computer name", "netbios computer name"):
                name_candidates.append(computer)
            if value := script_field(script, "os"):
                os_items.append(("SMB OS", value, "info"))
            if value := script_field(script, "domain", "domain name", "domain dns name"):
                domains.append(value)
        elif script_id.endswith("-ntlm-info"):
            if fqdn := script_field(script, "DNS_Computer_Name"):
                name_candidates.append(fqdn)
            if nb_comp := script_field(script, "NetBIOS_Computer_Name"):
                name_candidates.append(nb_comp)
            if dom := script_field(script, "DNS_Domain_Name"):
                domains.append(dom)
            if value := script_field(script, "Product_Version"):
                ntlm_items.append(("Windows version (NTLM)", value, "info"))
        elif script_id == "ldap-rootdse":
            if fqdn := script_field(script, "dnsHostName"):
                name_candidates.append(fqdn)
            if dom := script_field(script, "defaultNamingContext"):
                domains.append(dom)
        elif script_id == "clock-skew":
            value = " ".join(script.get("output", "").split()) or ", ".join(
                f"{key}: {val}"
                for key in ("mean", "deviation", "median")
                if (val := script_field(script, key)) is not None
            )
            if value:
                skew_items.append(("Clock skew", value, "info"))
        elif script_id == "smb2-time":
            if dt := script_field(script, "date"):
                server_times.append(f"{dt} (SMB2)")
        elif script_id in {"smb-security-mode", "smb2-security-mode", "smb-protocols"}:
            smb_items.extend(smb_details(script))

    for name in name_candidates:
        cleaned = name.strip()
        if not cleaned or cleaned == "<unsupported>":
            continue
        label = "FQDN" if "." in cleaned.rstrip(".") else "Hostname"
        add_unique_item(items, seen, label, cleaned, "info")

    for dom in domains:
        add_unique_item(items, seen, "Domain", dom, "info")
    for site in ad_sites:
        add_unique_item(items, seen, "AD Site", site, "info")
    for label, value, level in os_items + ntlm_items:
        add_unique_item(items, seen, label, value, level)
    if not os_items and ostypes:
        add_unique_item(items, seen, "OS", ", ".join(dict.fromkeys(ostypes)), "info")
    for label, value, level in smb_items + skew_items:
        add_unique_item(items, seen, label, value, level)
    if server_times and not skew_items:
        add_unique_item(items, seen, "Server time", server_times[0], "info")
    elif server_times:
        add_unique_item(items, seen, "Server time", server_times[0], "dim")

    for cert in certs.values():
        port_list = ", ".join(cert["ports"])
        add_unique_item(items, seen, f"TLS Cert ({port_list})", cert["desc"], cert["level"])

    for port in host.findall("ports/port"):
        redirects = {}
        for script in port.findall("script"):
            script_id = script.get("id")
            if script_id == "http-title":
                target = script_field(script, "redirect_url")
                if not target:
                    match = re.search(
                        r"^(?:Did not follow redirect to|Requested resource was)\s+(.+)$",
                        script.get("output", ""), re.MULTILINE,
                    )
                    target = match[1].strip() if match else None
                fallback_label = "HTTP redirect"
            elif script_id == "http-headers":
                target = script_field(script, "location")
                fallback_label = "HTTP Location"
            else:
                continue
            if target:
                status = script_field(script, "status")
                if status and re.fullmatch(r"3[0-9]{2}", status):
                    redirects[target] = f"HTTP redirect ({status})"
                else:
                    existing = redirects.get(target)
                    if existing is None or existing == "HTTP Location":
                        redirects[target] = fallback_label
        endpoint = f"{port.get('portid', '?')}/{port.get('protocol', '?')}"
        for target, label in redirects.items():
            add_unique_item(items, seen, f"{label} on {endpoint}", target, "info")

    return items


def parse_nmap_xml(path):
    try:
        root = ElementTree.parse(path).getroot()
    except ElementTree.ParseError as error:
        raise ValueError(f"Invalid scan XML in {path}: {error}") from error
    if root.tag != "nmaprun":
        raise ValueError(f"Expected an Nmap XML report: {path}")

    finished = root.find("runstats/finished")
    complete = finished is not None and finished.get("exit") in {None, "success"}
    timestamp_raw = (finished.get("time") if finished is not None else None) or root.get("start")
    try:
        scan_time = datetime.fromtimestamp(int(timestamp_raw), tz=timezone.utc)
    except (TypeError, ValueError, OSError):
        scan_time = datetime.now(timezone.utc)

    report = NmapReport(path=path, complete=complete)
    for host in root.findall("host"):
        label, host_order = host_label(host)
        host_report = HostReport(
            label=label,
            order=host_order,
            summary_items=host_details(host, scan_time),
        )
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") not in {"open", "open|filtered"}:
                continue
            protocol = port.get("protocol", "?")
            try:
                number = int(port.get("portid", ""))
            except ValueError:
                raise ValueError(f"Invalid port number in {path}") from None

            service = port.find("service")
            name = "—"
            product = "—"
            if service is not None:
                name = service.get("name") or "—"
                method = service.get("method")
                if name != "—" and method in {"table", "probed"}:
                    name += f" ({'port guess' if method == 'table' else 'probed'})"
                product = " ".join(
                    value for field in ("product", "version") if (value := service.get(field))
                ) or "—"
            endpoint = f"{number}/{protocol}"
            host_report.ports.append((
                (host_order, number, protocol),
                (label, endpoint, state.get("state"), name, product),
            ))
            for script in port.findall("script"):
                extracted = extract_port_script_finding(script)
                if extracted is not None:
                    text, level = extracted
                    host_report.script_findings.append((endpoint, script.get("id", "script"), text, level))
        report.hosts.append(host_report)

    report.hosts.sort(key=lambda item: item.order)
    return report


def parse_enum4linux_json(path):
    """Extract condensed, readable findings from an enum4linux-ng JSON output file."""
    data = json.loads(path.read_text(encoding="utf-8"))
    items = []

    roles = []
    if data.get("is_parent_dc"):
        roles.append("Parent DC")
    if data.get("is_child_dc"):
        roles.append("Child DC")
    if roles:
        items.append(("Domain Controller", ", ".join(roles), "warn"))

    smb_dom = data.get("smb_domain_info") or {}
    if isinstance(smb_dom, dict) and smb_dom:
        parts = []
        if smb_dom.get("FQDN"):
            parts.append(f"FQDN: {smb_dom['FQDN']}")
        if smb_dom.get("NetBIOS computer name"):
            parts.append(f"NetBIOS Host: {smb_dom['NetBIOS computer name']}")
        if smb_dom.get("NetBIOS domain name"):
            parts.append(f"NetBIOS Domain: {smb_dom['NetBIOS domain name']}")
        if smb_dom.get("DNS domain"):
            parts.append(f"DNS Domain: {smb_dom['DNS domain']}")
        if parts:
            items.append(("AD / SMB Identity", " | ".join(parts), "info"))

    rpc_dom = data.get("rpc_domain_info") or {}
    if isinstance(rpc_dom, dict) and rpc_dom:
        sid = rpc_dom.get("Domain SID")
        membership = rpc_dom.get("Membership")
        if sid or membership:
            text = " | ".join(p for p in (f"SID: {sid}" if sid else None, f"Role: {membership}" if membership else None) if p)
            items.append(("RPC Domain", text, "info"))

    os_info = data.get("os_info") or {}
    if isinstance(os_info, dict) and os_info.get("OS"):
        ver = " ".join(
            f"{k}={os_info[v]}"
            for k, v in (("ver", "OS version"), ("rel", "OS release"), ("build", "OS build"))
            if os_info.get(v)
        )
        items.append(("OS Info", f"{os_info['OS']} ({ver})" if ver else os_info["OS"], "info"))

    dialects = data.get("smb_dialects") or {}
    if isinstance(dialects, dict) and dialects:
        supported = [
            name for name, enabled in (dialects.get("Supported dialects") or {}).items() if enabled
        ]
        signing = dialects.get("SMB signing required")
        smb1 = dialects.get("SMB1 only")
        preferred = dialects.get("Preferred dialect")
        summary = " | ".join(p for p in (
            f"Preferred: {preferred}" if preferred else None,
            f"Supported: {', '.join(supported)}" if supported else None,
            f"Signing required: {signing}" if signing is not None else None,
            f"SMB1 only: {smb1}" if smb1 is not None else None,
        ) if p)
        level = "warn" if signing is False else "info"
        if summary:
            items.append(("SMB Dialects", summary, level))

    listeners = data.get("listeners") or {}
    if isinstance(listeners, dict) and listeners:
        up = [
            f"{name} ({info.get('port')})"
            for name, info in listeners.items()
            if isinstance(info, dict) and info.get("accessible")
        ]
        if up:
            items.append(("Accessible Services", ", ".join(up), "info"))

    sessions = data.get("sessions") or {}
    if isinstance(sessions, dict) and sessions:
        allowed = [
            key for key in ("null", "guest", "password", "Kerberos", "NTLM")
            if sessions.get(key)
        ]
        if allowed:
            level = "warn" if any(k in {"null", "guest"} for k in allowed) else "info"
            items.append(("Allowed Sessions", ", ".join(allowed), level))

    for key, label in (
        ("users", "Users"),
        ("groups", "Groups"),
        ("shares", "Shares"),
        ("policy", "Password Policy"),
        ("printers", "Printers"),
    ):
        value = data.get(key)
        if value:
            if isinstance(value, dict):
                preview = ", ".join(f"{k}" for k in list(value.keys())[:15])
                if len(value) > 15:
                    preview += f" (+{len(value) - 15} more)"
            elif isinstance(value, list):
                preview = ", ".join(str(v) for v in value[:15])
            else:
                preview = str(value)
            items.append((label, preview, "ok"))

    errors = data.get("errors") or {}
    if isinstance(errors, dict) and errors:
        items.append(("Unavailable / Denied", ", ".join(sorted(errors.keys())), "dim"))

    return items


def render_section_header(title, *, color, stream):
    bar = "─" * min(max(len(title) + 4, 24), 72)
    print(f"\n{paint(f'━━ {title} ━━', '1;96', color=color)}", file=stream)
    print(paint(bar, "2;36", color=color), file=stream)


def render_nmap_report(report, *, color, stream):
    if not report.complete:
        print("Report may be incomplete. Successful scan completion is not recorded.", file=sys.stderr)

    all_rows = []
    for host in report.hosts:
        print(paint(f"Host {display_text(host.label)}", "1;97", color=color), file=stream)
        for label, value, level in host.summary_items:
            key_text = paint(display_text(label), "36", color=color)
            val_text = paint(display_text(value), level_color(level) if level in {"warn", "alert", "ok"} else "", color=color)
            print(f"  {key_text}: {val_text}", file=stream)
        print(file=stream)
        all_rows.extend(host.ports)

    if not all_rows:
        print("No open or possibly open ports recorded.", file=stream)
    else:
        print_table(
            ("HOST", "PORT/PROTO", "STATE", "SERVICE", "PRODUCT/VERSION"),
            [row for _, row in sorted(all_rows)],
            color=color,
            stream=stream,
            cell_stylers={2: lambda state: "32" if state == "open" else "33"},
        )

    findings = [
        (host.label, endpoint, script_id, text, level)
        for host in report.hosts
        for endpoint, script_id, text, level in host.script_findings
    ]
    if findings:
        print(f"\n{paint('Script Findings:', '1;36', color=color)}", file=stream)
        for host_name, endpoint, script_id, text, level in findings:
            prefix = paint(f"  [{endpoint}]", "36", color=color)
            sid = paint(display_text(script_id), "1;37", color=color)
            msg = paint(display_text(text), level_color(level) if level in {"warn", "alert"} else "", color=color)
            print(f"{prefix} {sid}: {msg}", file=stream)


def style_text_line(label, line, *, color):
    if not color:
        return line
    if label == "Gobuster":
        if re.search(r"\(Status:\s*2\d\d\)", line):
            return paint(line, "32", color=True)
        if re.search(r"\(Status:\s*3\d\d\)", line):
            return paint(line, "36", color=True)
        if re.search(r"\(Status:\s*4\d\d\)", line):
            return paint(line, "33", color=True)
        if re.search(r"\(Status:\s*5\d\d\)", line):
            return paint(line, "31", color=True)
    if label == "WhatWeb":
        if line.startswith(("WhatWeb report", "Summary", "Status", "Title", "IP", "Detected Plugins:", "HTTP Headers:")):
            return paint(line, "1;36", color=True)
        if line.startswith("[ ") and line.endswith(" ]"):
            return paint(line, "1;33", color=True)
    return line


def render_text_artifact(label, path, *, color, stream):
    render_section_header(f"{display_text(label)} ({display_text(path.name)})", color=color, stream=stream)
    lines = clean_report_lines(path.read_text(encoding="utf-8", errors="replace"))
    if not lines:
        print(paint("(empty)", "2", color=color), file=stream)
        return
    for line in lines:
        print(style_text_line(label, line, color=color), file=stream)


def collect_scans_inventory(scans_dir):
    expected_names = {filename for _, filename in EXPECTED_SCANS}
    rows = []
    missing = []
    for label, filename in EXPECTED_SCANS:
        path = scans_dir / filename
        if path.is_file():
            size = path.stat().st_size
            status = f"Saved ({size} bytes)" if size else "Saved, empty"
            report_path = str(path)
        else:
            status = "Not available"
            report_path = "—"
            missing.append(f"{label} ({filename})")
        rows.append((label, status, report_path))

    extra_files = sorted(
        entry for entry in scans_dir.iterdir()
        if entry.is_file()
        and entry.name not in expected_names
        and entry.name not in NMAP_RAW_FILES
        and not entry.name.endswith(".exit")
        and not (entry.name == "enum4linux.yaml" and (scans_dir / "enum4linux.json").is_file())
    )
    for extra in extra_files:
        size = extra.stat().st_size
        status = f"Saved ({size} bytes)" if size else "Saved, empty"
        rows.append((extra.stem, status, str(extra)))

    return rows, missing, extra_files


def render_scan_directory(scans_dir, *, color=None, stream=None):
    target = sys.stdout if stream is None else stream
    use_color = terminal_supports_color(target) if color is None else color
    if not scans_dir.is_dir():
        raise ValueError(f"Scan directory does not exist: {scans_dir}")

    rows, missing, extra_files = collect_scans_inventory(scans_dir)
    render_section_header(f"Scan Summary ({scans_dir})", color=use_color, stream=target)
    print_table(
        ("SCAN", "STATUS", "PATH"),
        rows,
        color=use_color,
        stream=target,
        cell_stylers={
            1: lambda status: (
                "32" if status.startswith("Saved (")
                else ("33" if status == "Saved, empty" else "31")
            ),
        },
    )
    if missing:
        print(f"\n{paint('Not available:', '1;33', color=use_color)} {', '.join(missing)}", file=target)

    detailed_xml = scans_dir / "detailed.xml"
    fullscan_xml = scans_dir / "fullscan.xml"
    udp_xml = scans_dir / "udp-100.xml"
    if detailed_xml.is_file():
        render_section_header(f"Nmap Detailed Scan ({detailed_xml.name})", color=use_color, stream=target)
        render_nmap_report(parse_nmap_xml(detailed_xml), color=use_color, stream=target)
    elif fullscan_xml.is_file():
        render_section_header(f"Nmap Fast TCP Scan ({fullscan_xml.name})", color=use_color, stream=target)
        render_nmap_report(parse_nmap_xml(fullscan_xml), color=use_color, stream=target)
    if udp_xml.is_file():
        render_section_header(f"Nmap UDP Scan ({udp_xml.name})", color=use_color, stream=target)
        render_nmap_report(parse_nmap_xml(udp_xml), color=use_color, stream=target)

    enum_json = scans_dir / "enum4linux.json"
    if enum_json.is_file():
        render_section_header(f"Enum4linux Summary ({enum_json.name})", color=use_color, stream=target)
        try:
            items = parse_enum4linux_json(enum_json)
        except (OSError, ValueError, json.JSONDecodeError) as error:
            print(paint(f"Could not parse {enum_json.name}: {error}", "31", color=use_color), file=target)
        else:
            for label, value, level in items:
                key_text = paint(label, "36", color=use_color)
                val_text = paint(display_text(value), level_color(level) if level in {"warn", "dim", "ok"} else "", color=use_color)
                print(f"  {key_text}: {val_text}", file=target)

    for label, filename in (
        ("WhatWeb", "whatweb.txt"),
        ("WAFW00F", "wafw00f.txt"),
        ("Gobuster", "gobuster_anx.txt"),
    ):
        path = scans_dir / filename
        if path.is_file():
            render_text_artifact(label, path, color=use_color, stream=target)

    for extra in extra_files:
        if extra.suffix.lower() not in {".xml", ".gnmap"}:
            render_text_artifact(extra.stem, extra, color=use_color, stream=target)


def render_scan_directory_html(scans_dir, *, target_label=None):
    rows, missing, extra_files = collect_scans_inventory(scans_dir)
    title = html.escape(target_label or scans_dir.parent.name or scans_dir.name)
    sections = []

    def badge(text, kind):
        return f'<span class="badge badge-{kind}">{html.escape(text)}</span>'

    inv_rows_html = []
    for scan_name, status, path_str in rows:
        kind = "ok" if status.startswith("Saved (") else ("warn" if status == "Saved, empty" else "miss")
        inv_rows_html.append(
            f"<tr><td>{html.escape(scan_name)}</td><td>{badge(status, kind)}</td>"
            f"<td class='mono'>{html.escape(path_str)}</td></tr>"
        )
    missing_html = (
        f'<p class="missing"><strong>Not available:</strong> {html.escape(", ".join(missing))}</p>'
        if missing else ""
    )
    sections.append(
        "<section class='card'>"
        "<h2>Scan Inventory</h2>"
        "<table><thead><tr><th>Scan</th><th>Status</th><th>Path</th></tr></thead>"
        f"<tbody>{''.join(inv_rows_html)}</tbody></table>"
        f"{missing_html}</section>"
    )

    def nmap_section_html(heading, xml_path):
        report = parse_nmap_xml(xml_path)
        parts = [f"<section class='card'><h2>{html.escape(heading)}</h2>"]
        for host in report.hosts:
            parts.append(f"<h3>Host {html.escape(host.label)}</h3>")
            if host.summary_items:
                parts.append("<dl class='kv'>")
                for key, val, level in host.summary_items:
                    cls = f"val-{level}" if level in {"warn", "alert", "ok"} else ""
                    parts.append(f"<dt>{html.escape(key)}</dt><dd class='{cls}'>{html.escape(val)}</dd>")
                parts.append("</dl>")
            if host.ports:
                port_rows = []
                for _, (_, endpoint, state, service, product) in sorted(host.ports):
                    st_kind = "ok" if state == "open" else "warn"
                    port_rows.append(
                        f"<tr><td class='mono'>{html.escape(endpoint)}</td>"
                        f"<td>{badge(state, st_kind)}</td>"
                        f"<td>{html.escape(service)}</td>"
                        f"<td>{html.escape(product)}</td></tr>"
                    )
                parts.append(
                    "<table><thead><tr><th>Port/Proto</th><th>State</th><th>Service</th><th>Product/Version</th></tr></thead>"
                    f"<tbody>{''.join(port_rows)}</tbody></table>"
                )
            else:
                parts.append("<p class='muted'>No open or possibly open ports recorded.</p>")
            if host.script_findings:
                parts.append("<h4>Script Findings</h4><ul class='findings'>")
                for endpoint, script_id, text, level in host.script_findings:
                    cls = f"val-{level}" if level in {"warn", "alert"} else ""
                    parts.append(
                        f"<li><span class='mono'>[{html.escape(endpoint)}]</span> "
                        f"<strong>{html.escape(script_id)}</strong>: "
                        f"<span class='{cls}'>{html.escape(text)}</span></li>"
                    )
                parts.append("</ul>")
        parts.append("</section>")
        return "".join(parts)

    detailed_xml = scans_dir / "detailed.xml"
    fullscan_xml = scans_dir / "fullscan.xml"
    udp_xml = scans_dir / "udp-100.xml"
    if detailed_xml.is_file():
        sections.append(nmap_section_html(f"Nmap Detailed Scan ({detailed_xml.name})", detailed_xml))
    elif fullscan_xml.is_file():
        sections.append(nmap_section_html(f"Nmap Fast TCP Scan ({fullscan_xml.name})", fullscan_xml))
    if udp_xml.is_file():
        sections.append(nmap_section_html(f"Nmap UDP Scan ({udp_xml.name})", udp_xml))

    enum_json = scans_dir / "enum4linux.json"
    if enum_json.is_file():
        try:
            items = parse_enum4linux_json(enum_json)
        except (OSError, ValueError, json.JSONDecodeError) as error:
            sections.append(f"<section class='card'><h2>Enum4linux Summary</h2><p class='val-alert'>{html.escape(str(error))}</p></section>")
        else:
            dl = "".join(
                f"<dt>{html.escape(k)}</dt><dd class='{'val-' + lvl if lvl in {'warn', 'dim', 'ok'} else ''}'>{html.escape(v)}</dd>"
                for k, v, lvl in items
            )
            sections.append(f"<section class='card'><h2>Enum4linux Summary ({html.escape(enum_json.name)})</h2><dl class='kv'>{dl}</dl></section>")

    for label, filename in (
        ("WhatWeb", "whatweb.txt"),
        ("WAFW00F", "wafw00f.txt"),
        ("Gobuster", "gobuster_anx.txt"),
    ):
        path = scans_dir / filename
        if path.is_file():
            lines = clean_report_lines(path.read_text(encoding="utf-8", errors="replace"))
            body = "\n".join(lines) if lines else "(empty)"
            sections.append(
                f"<section class='card'><h2>{html.escape(label)} ({html.escape(filename)})</h2>"
                f"<pre>{html.escape(body)}</pre></section>"
            )

    for extra in extra_files:
        if extra.suffix.lower() not in {".xml", ".gnmap"}:
            lines = clean_report_lines(extra.read_text(encoding="utf-8", errors="replace"))
            body = "\n".join(lines) if lines else "(empty)"
            sections.append(
                f"<section class='card'><h2>{html.escape(extra.stem)} ({html.escape(extra.name)})</h2>"
                f"<pre>{html.escape(body)}</pre></section>"
            )

    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Scan Report - {title}</title>
<style>
  :root {{ --bg: #0f141b; --card: #171e29; --border: #283344; --fg: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8; --ok: #22c55e; --warn: #f59e0b; --miss: #ef4444; }}
  body {{ margin: 0; padding: 24px; background: var(--bg); color: var(--fg); font-family: system-ui, -apple-system, sans-serif; line-height: 1.5; }}
  header {{ max-width: 1120px; margin: 0 auto 20px; display: flex; justify-content: space-between; align-items: baseline; border-bottom: 1px solid var(--border); padding-bottom: 10px; }}
  h1 {{ margin: 0; font-size: 1.5rem; color: var(--accent); }}
  h2 {{ margin: 0 0 12px; font-size: 1.15rem; color: var(--accent); border-bottom: 1px solid var(--border); padding-bottom: 6px; }}
  h3, h4 {{ margin: 14px 0 8px; color: #f8fafc; }}
  .meta {{ color: var(--muted); font-size: 0.9rem; }}
  .card {{ max-width: 1120px; margin: 0 auto 18px; background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 16px 20px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 8px 0 12px; font-size: 0.92rem; }}
  th, td {{ text-align: left; padding: 7px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--accent); font-weight: 600; }}
  .mono, pre {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
  pre {{ background: #0b0f15; border: 1px solid var(--border); border-radius: 6px; padding: 12px; overflow-x: auto; white-space: pre-wrap; margin: 8px 0 0; font-size: 0.88rem; }}
  .kv {{ display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; margin: 8px 0 14px; }}
  dt {{ color: var(--accent); font-weight: 600; }}
  dd {{ margin: 0; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.8rem; font-weight: 600; }}
  .badge-ok {{ background: rgba(34,197,94,.18); color: #4ade80; }}
  .badge-warn {{ background: rgba(245,158,11,.18); color: #fbbf24; }}
  .badge-miss {{ background: rgba(239,68,68,.18); color: #f87171; }}
  .val-warn {{ color: #fbbf24; font-weight: 600; }}
  .val-alert {{ color: #f87171; font-weight: 600; }}
  .val-ok {{ color: #4ade80; }}
  .val-dim, .muted {{ color: var(--muted); }}
  .missing {{ color: #fbbf24; margin-top: 10px; }}
  .findings {{ margin: 6px 0 0; padding-left: 20px; }}
</style>
</head>
<body>
<header>
  <h1>Scan Report: {title}</h1>
  <span class="meta">Generated {html.escape(generated)}</span>
</header>
{''.join(sections)}
</body>
</html>
"""


def write_scan_reports(scans_dir, output_dir, *, target_label=None):
    """Write plain-text scan-report.log and standalone scan-report.html into output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    buffer = io.StringIO()
    render_scan_directory(scans_dir, color=False, stream=buffer)
    log_path = output_dir / "scan-report.log"
    html_path = output_dir / "scan-report.html"
    html_text = render_scan_directory_html(scans_dir, target_label=target_label)
    for path, content in ((log_path, buffer.getvalue()), (html_path, html_text)):
        # Replace each snapshot atomically without following existing output symlinks.
        temp = NamedTemporaryFile("w", dir=output_dir, encoding="utf-8", delete=False)
        try:
            with temp:
                temp.write(content)
            Path(temp.name).replace(path)
        finally:
            Path(temp.name).unlink(missing_ok=True)
    return log_path, html_path


def scan_xml_report(path):
    """Parse and print a single Nmap XML file to stdout."""
    render_nmap_report(parse_nmap_xml(path), color=terminal_supports_color(), stream=sys.stdout)


def scan_directory_report(scans_dir):
    """Render all available scans in scans_dir to stdout."""
    render_scan_directory(scans_dir, color=terminal_supports_color(), stream=sys.stdout)


def scan_report(target, *, project_getter=None):
    """Display an individual Nmap XML report or all reports for a target/directory."""
    candidate = Path(target)
    if candidate.is_file():
        scan_xml_report(candidate)
        return
    if candidate.is_dir():
        scans_subdir = candidate / "scans"
        if scans_subdir.is_dir() and not any(
            (candidate / filename).is_file() for _, filename in EXPECTED_SCANS
        ):
            scan_directory_report(scans_subdir)
        else:
            scan_directory_report(candidate)
        return
    if candidate.suffix.lower() == ".xml" or "/" in target or "\\" in target:
        raise ValueError(f"Scan file or directory does not exist: {candidate}")
    if project_getter is None:
        raise ValueError(f"Scan file or directory does not exist: {candidate}")
    project = project_getter()
    scan_directory_report(project / "recon" / safe_recon_name(target) / "scans")
