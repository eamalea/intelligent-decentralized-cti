"""Defang-tolerant regular expressions for the 5 P1 IOC types.

The patterns match *defanged* forms directly in the original text
(``evil[.]com``, ``hxxp://``, ``1.2.3[.]4``...) so that character offsets
always refer to the untouched report. Normalisation happens afterwards.
"""
from __future__ import annotations

import re

# a "dot", possibly defanged
DOT = r"(?:\.|\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}|．)"
_DOT_RX = re.compile(DOT, re.I)

_OCTET = r"\d{1,3}"
_PORT = r"(?:(?::|\[:\])(?P<port>\d{1,5}))?"
IPV4 = re.compile(
    rf"(?<![\w.\-])(?P<ip>{_OCTET}{DOT}{_OCTET}{DOT}{_OCTET}{DOT}{_OCTET}){_PORT}(?![\w\-]|{DOT}\d|\.\w)",
    re.I,
)

_LABEL = r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?"
_TLD = r"(?:[a-z]{2,24}|xn--[a-z0-9\-]{2,59})"
DOMAIN = re.compile(
    rf"(?<![\w\-\\/.])(?P<domain>(?:{_LABEL}{DOT})+{_TLD})(?![\w\-]|{DOT}[a-z0-9]|\.\w)",
    re.I,
)

_SCHEME = r"(?:https?|hxxps?|h\*\*ps?|hxtps?|ftp|fxp|sftp)"
_SCHEME_SEP = r"(?:://|\[://\]|\[:\]//|:\[//\]|\[:\]\[//\]|\(:\)//|\[:/\]/)"
URL = re.compile(rf"(?P<url>\b{_SCHEME}{_SCHEME_SEP}[^\s\"'<>`|\\^{{}}]+)", re.I)
# scheme-less URL: a domain or IPv4 immediately followed by a path
SCHEMELESS_URL = re.compile(
    rf"(?<![\w\-\\/.@\[])(?P<url>(?:(?:{_LABEL}{DOT})+{_TLD}|{_OCTET}{DOT}{_OCTET}{DOT}{_OCTET}{DOT}{_OCTET})"
    rf"(?::\d{{1,5}})?/[^\s\"'<>`|\\^{{}}]+)",
    re.I,
)

MD5 = re.compile(r"(?<![0-9A-Za-z_])(?P<hash>[0-9a-fA-F]{32})(?![0-9A-Za-z_])")
SHA256 = re.compile(r"(?<![0-9A-Za-z_])(?P<hash>[0-9a-fA-F]{64})(?![0-9A-Za-z_])")

# label preceding a hash, used to detect "SHA-256: <32 hex chars>" inconsistencies
HASH_LABEL = re.compile(r"\b(md5|sha-?1|sha-?256|sha-?512|sha-?384|ssdeep|imphash)\b", re.I)

# words around an indicator that make it more likely to be a real IOC
CONTEXT_CUES = re.compile(
    r"\b(c2|c&c|cnc|command[- ]and[- ]control|iocs?|indicators?|malicious|beacon(?:ing|s)?|callback|"
    r"exfiltrat\w*|payloads?|droppers?|hash(?:es)?|md5|sha-?256|domains?|ip address(?:es)?|"
    r"hosted|download(?:ed|s)?|staging|phishing|attacker|threat actors?|infrastructure|"
    r"communicat\w*|connect\w*|resolv\w*|implant|backdoor|trojan|ransomware|loader|stealer)\b",
    re.I,
)
VERSION_PREFIX = re.compile(r"(?:\bversions?|\bver\.?|\bv|\bbuild|\brelease|\bfirmware|\bupdate|\bpatch)\s*$", re.I)
FILE_CONTEXT = re.compile(
    r"\b(files?|filenames?|executables?|binar(?:y|ies)|scripts?|dlls?|archives?|attachments?|named|saved as|"
    r"dropped|document|macro)\b",
    re.I,
)


def count_defang_tokens(raw: str) -> int:
    n = len(re.findall(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\[:\]|\[://\]|hxxp|h\*\*p|\[/\]", raw, re.I))
    return n


def refang_ioc(raw: str) -> str:
    """Refang a single matched indicator (not a whole document)."""
    s = _DOT_RX.sub(".", raw)
    s = re.sub(r"^(?:hxxp|h\*\*p|hxtp)", "http", s, flags=re.I)
    s = re.sub(r"^fxp", "ftp", s, flags=re.I)
    s = re.sub(r"\[:\]\[//\]|\[://\]|\[:\]//|:\[//\]|\(:\)//|\[:/\]/", "://", s)
    s = s.replace("[:]", ":").replace("[/]", "/")
    return s
