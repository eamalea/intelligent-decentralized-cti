"""Syntactic validation, normalisation and false-positive heuristics per IOC type."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from functools import lru_cache
from urllib.parse import urlsplit, urlunsplit

# ---------------------------------------------------------------- public suffixes
@lru_cache(maxsize=1)
def _tld_extractor():
    import tldextract

    # Offline: use the Public Suffix List snapshot bundled with tldextract
    # (never downloads anything at runtime).
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=False)


def split_domain(domain: str) -> tuple[str, str, str]:
    """Return (subdomain, registered-label, public suffix)."""
    ext = _tld_extractor()(domain)
    return ext.subdomain, ext.domain, ext.suffix


# TLDs that are also common file extensions -> "invoice.zip", "run.sh", "setup.app"...
FILE_EXTENSION_TLDS = {
    "zip", "mov", "py", "sh", "pl", "rs", "md", "ps", "so", "app", "one", "cc", "bz", "ms",
    "exe", "dll", "bat", "ini", "jar", "pdf", "doc", "docx", "xls", "xlsx", "js", "vbs", "lnk",
    "hta", "iso", "msi", "tmp", "dat", "log", "txt", "bin", "sys", "cpl", "scr", "ps1", "php",
}

# Widely-referenced benign/reference domains. Appearing in a report is usually a
# *reference* (advisory link, vendor blog), not an indicator. They are flagged,
# never silently dropped.
COMMON_BENIGN_DOMAINS = {
    "microsoft.com", "windows.com", "windowsupdate.com", "live.com", "office.com", "office365.com",
    "outlook.com", "azure.com", "msn.com", "bing.com", "google.com", "gstatic.com", "youtube.com",
    "github.com", "githubusercontent.com", "gitlab.com", "apple.com", "icloud.com", "amazon.com",
    "facebook.com", "twitter.com", "x.com", "linkedin.com", "instagram.com", "wikipedia.org",
    "mozilla.org", "w3.org", "adobe.com", "oracle.com", "cisco.com", "vmware.com", "citrix.com",
    "fortinet.com", "fortiguard.com", "paloaltonetworks.com", "ivanti.com", "mitre.org",
    "cisa.gov", "us-cert.gov", "fbi.gov", "ic3.gov", "nsa.gov", "nist.gov", "dhs.gov", "treasury.gov",
    "justice.gov", "state.gov", "defense.gov", "cyber.gov.au", "ncsc.gov.uk", "ncsc.govt.nz",
    "cyber.gc.ca", "bsi.bund.de", "ssi.gouv.fr", "cert.ssi.gouv.fr", "enisa.europa.eu",
    "virustotal.com", "abuse.ch", "shodan.io", "mandiant.com", "fireeye.com", "crowdstrike.com",
    "kaspersky.com", "securelist.com", "sophos.com", "eset.com", "welivesecurity.com",
    "trendmicro.com", "symantec.com", "broadcom.com", "mcafee.com", "proofpoint.com",
    "recordedfuture.com", "talosintelligence.com", "unit42.paloaltonetworks.com", "checkpoint.com",
    "sentinelone.com", "secureworks.com", "malwarebytes.com", "bleepingcomputer.com",
    "first.org", "cve.org", "nvd.nist.gov", "example.com", "example.org", "example.net",
}
SHARED_HOSTING_SUFFIXES = {
    "amazonaws.com", "cloudfront.net", "azurewebsites.net", "blob.core.windows.net", "herokuapp.com",
    "ngrok.io", "ngrok-free.app", "trycloudflare.com", "workers.dev", "pages.dev", "duckdns.org",
    "no-ip.com", "ddns.net", "000webhostapp.com", "glitch.me", "firebaseapp.com", "web.app",
    "appspot.com", "dropbox.com", "discord.com", "discordapp.com", "pastebin.com", "telegram.org",
    "t.me", "onedrive.live.com", "sharepoint.com",
}
COMMON_BENIGN_DOMAINS |= {
    "cisecurity.org", "owasp.org", "sans.org", "cloudflare.com", "akamai.com", "godaddy.com",
    "stopransomware.gov", "ietf.org", "rfc-editor.org", "python.org", "npmjs.com", "docker.com",
}
WEBMAIL_PROVIDERS = {
    "gmail.com", "googlemail.com", "yahoo.com", "hotmail.com", "aol.com", "protonmail.com", "proton.me",
    "protonmail.ch", "tutanota.com", "tuta.io", "mail.com", "gmx.com", "gmx.de", "yandex.ru", "yandex.com",
    "mail.ru", "zoho.com", "icloud.com", "onionmail.org", "cock.li", "msgsafe.io",
}
IP_LOOKUP_SERVICES = {
    "ipify.org", "api.ipify.org", "icanhazip.com", "ident.me", "ipinfo.io", "ipecho.net", "myexternalip.com",
    "checkip.amazonaws.com", "ifconfig.me", "ip-api.com", "checkip.dyndns.org", "wtfismyip.com",
    "ipapi.co", "api.myip.com", "myip.opendns.com",
}
# RFC 2606 / RFC 6761 names: absent from the Public Suffix List, but they are the correct way to
# write fictitious indicators (e.g. "attack.example" in the specification). Kept and flagged.
RESERVED_TLDS = {"example", "test", "invalid"}
PUBLIC_DNS_RESOLVERS = {
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222",
    "208.67.220.220", "4.2.2.1", "4.2.2.2", "64.6.64.6", "94.140.14.14",
}
DOC_NETWORKS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


@dataclass
class Validation:
    valid: bool
    value: str = ""
    flags: list[str] = field(default_factory=list)
    attributes: dict = field(default_factory=dict)
    reason: str = ""


# ---------------------------------------------------------------- IPv4
def validate_ipv4(raw_ip: str) -> Validation:
    parts = raw_ip.split(".")
    if len(parts) != 4 or not all(p.isdigit() for p in parts):
        return Validation(False, reason="not four numeric octets")
    flags: list[str] = []
    if any(len(p) > 1 and p.startswith("0") for p in parts):
        flags.append("leading_zeros")  # ambiguous (octal in some parsers); normalised to decimal
    octets = [int(p) for p in parts]
    if any(o > 255 for o in octets):
        return Validation(False, reason="octet > 255")
    value = ".".join(str(o) for o in octets)
    ip = ipaddress.ip_address(value)
    attrs: dict = {"ip_class": "public"}
    if any(ip in n for n in DOC_NETWORKS):
        flags.append("documentation_range")
        attrs["ip_class"] = "documentation"
    elif ip.is_unspecified:
        flags.append("unspecified_address")
        attrs["ip_class"] = "unspecified"
    elif ip.is_loopback:
        flags.append("loopback")
        attrs["ip_class"] = "loopback"
    elif ip.is_link_local:
        flags.append("link_local")
        attrs["ip_class"] = "link_local"
    elif ip.is_multicast:
        flags.append("multicast")
        attrs["ip_class"] = "multicast"
    elif value == "255.255.255.255" or ip.is_reserved:
        flags.append("reserved_range")
        attrs["ip_class"] = "reserved"
    elif ip.is_private or ip in ipaddress.ip_network("100.64.0.0/10"):
        flags.append("private_range")
        attrs["ip_class"] = "private"
    if value in PUBLIC_DNS_RESOLVERS:
        flags.append("public_dns_resolver")
    return Validation(True, value, flags, attrs)


# ---------------------------------------------------------------- domain
_LABEL_RX = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def validate_domain(raw_domain: str) -> Validation:
    d = raw_domain.strip().rstrip(".").lower()
    if len(d) > 253 or "." not in d:
        return Validation(False, reason="length or missing dot")
    labels = d.split(".")
    if not all(_LABEL_RX.match(lbl) for lbl in labels):
        return Validation(False, reason="invalid label")
    if labels[-1].isdigit():
        return Validation(False, reason="numeric TLD")
    if any(re.fullmatch(r"x{3,}", lbl) for lbl in labels) or re.fullmatch(r"x+", labels[-1]):
        return Validation(False, reason="redaction placeholder (xxx.xxx)")
    if labels[-1] == "onion":  # Tor hidden service (special-use TLD, not in the PSL)
        if len(labels) >= 2 and re.fullmatch(r"[a-z2-7]{16}|[a-z2-7]{56}", labels[-2]):
            return Validation(True, d, ["tor_onion"], {"registered_domain": ".".join(labels[-2:]),
                                                      "public_suffix": "onion", "subdomain": ".".join(labels[:-2])})
        return Validation(False, reason="malformed .onion address")
    sub, reg, suffix = split_domain(d)
    flags: list[str] = []
    if not suffix and labels[-1] in RESERVED_TLDS:
        sub, reg, suffix = ".".join(labels[:-2]), labels[-2], labels[-1]
        flags.append("reserved_tld")
    if not suffix or not reg:
        return Validation(False, reason="unknown public suffix")
    attrs = {}
    # canonical form: a leading "www." is not part of the indicator
    if sub == "www" or sub.startswith("www."):
        attrs["www_prefix"] = True
        d = d[4:]
        sub = sub[4:] if sub.startswith("www.") else ""
    registered = f"{reg}.{suffix}"
    attrs.update({"registered_domain": registered, "public_suffix": suffix, "subdomain": sub})
    if suffix.split(".")[-1] in FILE_EXTENSION_TLDS:
        flags.append("filename_like")
    if registered in COMMON_BENIGN_DOMAINS or d in COMMON_BENIGN_DOMAINS:
        flags.append("common_benign_domain")
    if suffix.split(".")[0] in ("gov", "mil") or suffix.endswith(".gov") or suffix in ("gouv.fr", "gc.ca"):
        flags.append("government_domain")
    if registered in WEBMAIL_PROVIDERS:
        flags.append("webmail_provider")
    if d in IP_LOOKUP_SERVICES or registered in IP_LOOKUP_SERVICES:
        flags.append("public_ip_lookup_service")
    if len(reg) == 1 and not sub:
        flags.append("single_char_label")
    if any(d == s or d.endswith("." + s) for s in SHARED_HOSTING_SUFFIXES):
        flags.append("shared_hosting_service")
    if any(lbl.startswith("xn--") for lbl in labels):
        flags.append("punycode")
    return Validation(True, d, flags, attrs)


# ---------------------------------------------------------------- URL
def validate_url(refanged: str, schemeless: bool = False) -> Validation:
    candidate = refanged if not schemeless else "http://" + refanged
    try:
        parts = urlsplit(candidate)
        host = parts.hostname or ""
        port = parts.port  # may raise ValueError
    except ValueError:
        return Validation(False, reason="unparseable URL")
    if parts.scheme.lower() not in {"http", "https", "ftp", "sftp"} or not host:
        return Validation(False, reason="bad scheme or host")
    flags: list[str] = []
    attrs: dict = {"scheme": parts.scheme.lower(), "host": host, "port": port}
    host_v = validate_ipv4(host) if re.fullmatch(r"[\d.]+", host) else validate_domain(host)
    if not host_v.valid:
        return Validation(False, reason=f"invalid host ({host_v.reason})")
    attrs["host_type"] = "ipv4" if re.fullmatch(r"[\d.]+", host) else "domain"
    for f in host_v.flags:
        if f in {"private_range", "documentation_range", "loopback", "common_benign_domain",
                 "shared_hosting_service", "reserved_range", "unspecified_address", "punycode",
                 "government_domain", "reserved_tld"}:
            flags.append(f"host_{f}")
    attrs.update({k: v for k, v in host_v.attributes.items() if k in ("registered_domain", "ip_class")})
    canon_host = host_v.value if attrs["host_type"] == "ipv4" else host.lower().rstrip(".")
    netloc = canon_host + (f":{port}" if port else "")
    if parts.username or parts.password:
        flags.append("credentials_in_url")
        netloc = parts.netloc.rsplit("@", 1)[0] + "@" + netloc
    path = parts.path or ("" if schemeless else "/")
    normalized = urlunsplit((parts.scheme.lower(), netloc, path, parts.query, parts.fragment))
    if schemeless:
        normalized = normalized[len("http://"):]
        flags.append("schemeless")
    return Validation(True, normalized, flags, attrs)


# ---------------------------------------------------------------- hashes
def validate_hash(raw: str, expected_len: int) -> Validation:
    h = raw.lower()
    if len(h) != expected_len or not re.fullmatch(r"[0-9a-f]+", h):
        return Validation(False, reason="wrong length or non-hex")
    flags: list[str] = []
    if len(set(h)) <= 4:
        flags.append("low_entropy")  # e.g. 000..0, ffff..f, placeholders
    if h.isdigit():
        flags.append("all_digits")
    if re.fullmatch(r"[a-f]+", h):
        flags.append("all_letters")
    return Validation(True, h, flags, {"algorithm": "md5" if expected_len == 32 else "sha256"})


def trim_url_tail(url: str) -> str:
    """Remove trailing punctuation that belongs to the sentence, not the URL."""
    while url:
        last = url[-1]
        if last in ".,;:!?'\"":
            url = url[:-1]
            continue
        if last == ")" and url.count("(") < url.count(")"):
            url = url[:-1]
            continue
        if last == "]" and not url.endswith("[.]") and url.count("[") < url.count("]"):
            url = url[:-1]
            continue
        break
    return url
