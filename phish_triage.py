#!/usr/bin/env python3
"""Defensive, offline-first phishing email triage for Windows and Python 3.10+."""

from __future__ import annotations

import argparse
import base64
import copy
from difflib import SequenceMatcher
import getpass
import hashlib
import html as html_lib
import http.client
import io
import ipaddress
import json
import logging
import math
import mimetypes
import os
import random
import re
import socket
import sys
import tempfile
import threading
import time
import unicodedata
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone
from email.errors import MessageError
from email import policy
from email.header import decode_header
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, quote, urlencode, urlparse
from urllib.request import (
    HTTPHandler, HTTPSHandler, HTTPRedirectHandler, Request, build_opener,
    getproxies, urlopen,
)

import cli_ui

SUCCESS_LEVEL = 25
logging.addLevelName(SUCCESS_LEVEL, "SUCCESS")


class _SuccessLogger(logging.Logger):
    def success(self, message: Any, *args: Any, **kwargs: Any) -> None:
        if self.isEnabledFor(SUCCESS_LEVEL):
            self._log(SUCCESS_LEVEL, message, args, **kwargs)


logging.setLoggerClass(_SuccessLogger)
LOG = logging.getLogger("phish_triage")


class _TerminalSpinner:
    _frames = "|/-\\"
    _label = "[*] RUNNING [|]"

    def __init__(self, stream: Any, stdout: Any):
        self.stream = stream
        self.enabled = self._is_tty(stream) and self._is_tty(stdout)
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._running = False
        self._paused = False
        self._line_visible = False
        self._frame_index = 0
        self._log_handler: Any = None

    @staticmethod
    def _is_tty(stream: Any) -> bool:
        try:
            return bool(stream.isatty())
        except (AttributeError, OSError, ValueError):
            return False

    def _write_locked(self, text: str) -> None:
        try:
            self.stream.write(text)
            self.stream.flush()
        except (OSError, ValueError):
            self.enabled = False
            self._line_visible = False
            self._running = False
            self._stop_event.set()

    def _clear_locked(self) -> None:
        if self._line_visible:
            self._write_locked("\r" + (" " * len(self._label)) + "\r")
            self._line_visible = False

    def _draw_locked(self) -> None:
        if self.enabled and self._running and not self._paused:
            self._write_locked(cli_ui.colorize(
                f"\r[*] RUNNING [{self._frames[self._frame_index]}]",
                "cyan",
                self.stream,
            ))
            self._line_visible = self.enabled

    def _animate(self) -> None:
        while not self._stop_event.wait(0.12):
            with self._lock:
                if self._running and not self._paused:
                    self._clear_locked()
                    self._frame_index = (self._frame_index + 1) % len(self._frames)
                    self._draw_locked()

    def start(self) -> None:
        if not self.enabled:
            return
        with self._lock:
            if self._running:
                return
            self._running = True
            self._paused = False
            self._stop_event.clear()
            self._draw_locked()
            self._thread = threading.Thread(target=self._animate, name="phish-triage-spinner", daemon=True)
            self._thread.start()

    def pause(self) -> None:
        with self._lock:
            self._paused = True
            self._clear_locked()

    def resume(self) -> None:
        with self._lock:
            self._paused = False
            self._draw_locked()

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            self._running = False
            self._paused = False
            self._clear_locked()
            thread = self._thread
            self._thread = None
        if thread and thread is not threading.current_thread():
            thread.join()

    def flush_buffered_logs(self) -> None:
        handler = self._log_handler
        if handler is not None:
            handler.flush_buffered()


class _SpinnerAwareHandler(logging.StreamHandler):
    def __init__(self, spinner: _TerminalSpinner):
        super().__init__(spinner.stream)
        self.spinner = spinner
        self._buffered_records: list[logging.LogRecord] = []
        self.spinner._log_handler = self

    def emit(self, record: logging.LogRecord) -> None:
        with self.spinner._lock:
            if self.spinner._paused:
                self._buffered_records.append(record)
                return
            self.spinner._clear_locked()
            super().emit(record)
            self.spinner._draw_locked()

    def flush_buffered(self) -> None:
        with self.spinner._lock:
            records, self._buffered_records = self._buffered_records, []
            self.spinner._clear_locked()
            for record in records:
                super().emit(record)


_TERMINAL_SPINNER: _TerminalSpinner | None = None

URL_RE = re.compile(r"""(?i)\bhttps?://[^\s<>"'`]+""")
IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{3,}")
UTF16LE_RUN_RE = re.compile(rb"(?:[\x20-\x7e]\x00){3,}")
RECEIVED_CLAUSE_RE = re.compile(
    r"\b(envelope-from|envelope-to|from|by|with|id|via|for|helo|size)\s+",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
PDF_TOKENS = (b"/JS", b"/JavaScript", b"/OpenAction", b"/AA", b"/Launch", b"/URI")
OLE_CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
OFFICE_FORMAT_BY_EXTENSION = {
    ".doc": "legacy Word document", ".dot": "legacy Word template",
    ".xls": "legacy Excel workbook", ".xlt": "legacy Excel template",
    ".ppt": "legacy PowerPoint presentation", ".pot": "legacy PowerPoint template",
    ".docx": "OOXML Word document", ".docm": "macro-enabled OOXML Word document",
    ".dotx": "OOXML Word template", ".dotm": "macro-enabled OOXML Word template",
    ".xlsx": "OOXML Excel workbook", ".xlsm": "macro-enabled OOXML Excel workbook",
    ".xltx": "OOXML Excel template", ".xltm": "macro-enabled OOXML Excel template",
    ".xlam": "macro-enabled OOXML Excel add-in",
    ".pptx": "OOXML PowerPoint presentation", ".pptm": "macro-enabled OOXML PowerPoint presentation",
    ".potx": "OOXML PowerPoint template", ".potm": "macro-enabled OOXML PowerPoint template",
    ".odt": "OpenDocument text", ".ott": "OpenDocument text template",
    ".ods": "OpenDocument spreadsheet", ".ots": "OpenDocument spreadsheet template",
    ".odp": "OpenDocument presentation", ".otp": "OpenDocument presentation template",
}
MACRO_ENABLED_OFFICE_EXTENSIONS = {
    ".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".potm",
}
OFFICE_ZIP_MARKERS = {
    "word/document.xml": "OOXML Word document",
    "word/vbaproject.bin": "OOXML Word VBA project",
    "xl/workbook.xml": "OOXML Excel workbook",
    "xl/vbaproject.bin": "OOXML Excel VBA project",
    "ppt/presentation.xml": "OOXML PowerPoint presentation",
    "ppt/vbaproject.bin": "OOXML PowerPoint VBA project",
    "vbaproject.bin": "Office VBA project",
    "content.xml": "OpenDocument container",
    "meta.xml": "OpenDocument container",
    "manifest.xml": "OpenDocument container",
    "meta-inf/manifest.xml": "OpenDocument container",
}
OFFICE_TEXT_ENTRY_EXTENSIONS = {
    ".xml", ".rels", ".txt", ".vml", ".js", ".jse", ".vbs", ".vbe",
    ".ps1", ".psm1", ".hta", ".html", ".htm",
}
RELATIONSHIP_TAG_RE = re.compile(r"<(?:[\w.-]+:)?Relationship\b[^>]*>", re.IGNORECASE)
XML_ATTRIBUTE_RE = re.compile(r"""([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
XLINK_HREF_RE = re.compile(r"""(?i)\bxlink:href\s*=\s*(?:"([^"]*)"|'([^']*)')""")
IP_DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)
NETWORK_TIMEOUT = 2.0
MAX_NETWORK_ATTEMPTS = 2
HTTP_ENRICHMENT_MAX_ATTEMPTS = 1
MAX_ENRICHMENT_WORKERS = 16
MAX_BATCH_GEMINI_CALLS = 20
RDAP_HTTP_TIMEOUT = 1.0
RDAP_DNS_FALLBACK_TIMEOUT = 1.2
RDAP_IP_FALLBACK_TIMEOUT = 0.5
RDAP_MAX_FALLBACK_IPS = 1
RDAP_MAX_REDIRECTS = 2
RDAP_MAX_RETRY_DELAY = 2.0
RDAP_MAX_RATE_LIMIT_RETRIES = 1
PUBLIC_DNS_NAMESERVERS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")
MAX_PUBLIC_DNS_ATTEMPTS = 2
_PUBLIC_DNS_LOCK = threading.Lock()
_LAST_WORKING_PUBLIC_DNS_NAMESERVER: str | None = None
_RDAP_HOST_FAILURE_CACHE: dict[str, dict[str, Any]] = {}
_RDAP_HOST_FAILURE_LOCK = threading.Lock()
_RDAP_HTTP_RESULT_CACHE: dict[str, tuple[dict[str, Any] | None, dict[str, Any]]] = {}
VT_ANALYSIS_MAX_POLLS = 8
VT_ANALYSIS_POLL_INTERVAL = 2.0


class _RDAPRedirectHandler(HTTPRedirectHandler):
    max_redirections = RDAP_MAX_REDIRECTS
    max_repeats = RDAP_MAX_REDIRECTS


RISKY_EXTENSIONS = {
    ".ade", ".adp", ".bat", ".chm", ".cmd", ".com", ".cpl", ".dll", ".exe",
    ".hta", ".img", ".iso", ".jar", ".js", ".jse", ".lnk", ".msi", ".msp",
    ".ocx", ".ps1", ".psm1", ".reg", ".scr", ".sct", ".sys", ".vbe", ".vbs",
    ".wsf", ".wsh",
}
BUILTIN_KEYWORDS = [
    "iex", "iwr", "irm", "invoke-expression", "invoke-command", "invoke-webrequest",
    "invoke-restmethod", "invoke-item", "invoke-wmimethod", "invoke-cimmethod",
    "powershell", "powershell.exe", "pwsh", "pwsh.exe", "cmd.exe", "cmd /c",
    "-enc", "-encodedcommand", "-ep bypass", "-executionpolicy bypass", "-w hidden",
    "-windowstyle hidden", "-nop", "-noprofile", "-noninteractive", "-noexit",
    "mshta", "rundll32", "regsvr32", "wscript", "cscript", "certutil",
    "bitsadmin", "msiexec", "installutil", "regasm", "regsvcs", "msbuild",
    "forfiles", "wmic", "schtasks", "sc.exe", "sc create", "net.exe", "wevtutil",
    "vssadmin", "bcdedit", "wbadmin", "odbcconf", "mavinject", "cmstp",
    "control.exe", "hh.exe", "presentationhost", "ieexec", "dfsvc",
    "desktopimgdownldr.exe", "infdefaultinstall.exe", "msxsl.exe", "csc.exe",
    "vbc.exe", "jsc.exe", "regsvr32 /s", "regsvr32 /i", "rundll32 javascript",
    "rundll32 url.dll", "mshta javascript", "mshta vbscript", "certutil -urlcache",
    "certutil -decode", "bitsadmin /transfer", "bitsadmin /download",
    "start-bitstransfer", "downloadstring", "downloadfile", "uploadstring",
    "uploadfile", "net.webclient", "winhttp.winhttprequest", "microsoft.xmlhttp",
    "msxml2.xmlhttp", "msxml2.serverxmlhttp", "urlmon.dll", "wininet.dll",
    "virtualalloc", "virtualprotect", "writeprocessmemory", "createremotethread",
    "ntcreatethreadex", "queueuserapc", "getprocaddress", "loadlibrary",
    "createprocess", "shellexecute", "process.start", "invoke-shellcode",
    "wscript.shell", "shell.application", "activexobject", "createobject(",
    "getobject(", "adodb.stream", "adodb.connection", "scripting.filesystemobject",
    "outlook.application", "assembly.load", "reflection.assembly", "add-type",
    "win32_process", "win32_shadowcopy", "win32_eventfilter",
    "commandlineeventconsumer", "activescripteventconsumer", "filtertoconsumerbinding",
    "powershell createinstance", "register-cimprovider", "wmic process",
    "currentversion\\run", "software\\microsoft\\windows\\currentversion\\run",
    "software\\wow6432node\\microsoft\\windows\\currentversion\\run",
    "policies\\explorer\\run", "winlogon\\shell", "winlogon\\userinit",
    "appinit_dlls", "image file execution options", "silentprocessexit",
    "inprocserver32", "delegateexecute", "shell\\open\\command", "startup folder",
    "scheduled task", "schtasks /create", "service create", "sc create",
    "netsh portproxy", "netsh advfirewall", "fodhelper", "eventvwr",
    "computerdefaults", "sdclt", "autoopen", "auto_open", "autoexec",
    "document_open", "workbook_open", "enable macros", "enable content",
    "javascript:", "vbscript:", "data:application", "file://",
    "frombase64string", "to-base64string", "base64string", "fromcharcode",
    "charcodeat", "atob(", "btoa(", "unescape(", "decodeuricomponent",
    "split('').reverse", "reverse().join", "rot13", "shellcode", "meterpreter",
    "cobalt strike", "beacon", "empire", "sliver", "reverse_tcp", "bind_tcp",
    "virtualalloc", "writeprocessmemory", "createremotethread", "amsiutils",
    "amsiinitfailed", "disable-realtimemonitoring", "add-mppreference",
    "exclusionpath", "cryptunprotectdata", "cryptdecrypt", "cryptencrypt",
    "cryptostream", "aesmanaged", "rijndaelmanaged", "gzipstream", "deflatestream",
    "memorystream", "convertto-securestring", "encrypt", "decrypt", "obfuscation",
    "obfuscated", "encodedcommand", "invoke-expression", "persistence",
    "credential dump", "mimikatz", "sekurlsa", "procdump", "lsass", "ntds.dit",
    "lsadump", "hashdump", "dcsync", "kerberoast", "asreproast", "keylogger",
    "vssadmin delete shadows", "wbadmin delete catalog", "bcdedit /set",
    "wevtutil cl", "clear-eventlog", "auditpol /clear", "reg add", "reg delete",
    "reg save", "net user", "net localgroup", "whoami /all", "ipconfig /all",
    "systeminfo", "tasklist /v", "nltest /dclist", "dsquery", "adfind",
    "download", "start /b", "start /min", "credential manager", "run key",
    "com hijack", "clsid\\", "\\\\.\\pipe\\", "url protocol", "protocol handler",
    "application/x-msdownload", "application/x-vbscript", "application/javascript",
    "-e ", "-ec ", "-ep ", "-noni", "-sta", "-mta", "-encodedarguments",
    "-inputformat none", "-outputformat text", "-version 2", "-useb", "-windowstyle",
    "-hidden", "-command", "-file", "powershell -enc", "powershell -nop",
    "powershell -w hidden", "pwsh -enc", "pwsh -nop", "executionpolicy bypass",
    "scriptblock.create", "scriptblock::create", "system.management.automation",
    "system.reflection.assembly", "reflection.assembly.load",
    "system.convert]::frombase64string", "convert]::frombase64string",
    "system.io.compression.gzipstream", "system.io.compression.deflatestream",
    "system.security.cryptography", "system.security.securestring",
    "system.runtime.interopservices", "system.runtime.serialization",
    "marshal.copy", "dllimport", "addscript(", "invoke(", "begininvoke",
    "downloadstring(", "downloadfile(", "download-data", "webrequest.create",
    "urlmon!urldownloadtofile", "urldownloadtofile", "urldownloadtocachefile",
    "winhttp.winhttprequest.5.1", "microsoft.xmlhttp.6.0", "msxml2.xmlhttp.6.0",
    "bitsadmin /setnotifycmdline", "bitsadmin /setminretrydelay",
    "certutil -decodehex", "certutil -encode", "certutil -verify",
    "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe",
    "msiexec.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "msbuild.exe",
    "forfiles.exe", "wmic.exe", "schtasks.exe", "sc.exe create", "net.exe user",
    "odbcconf.exe", "mavinject.exe", "cmstp.exe", "msxsl.exe", "hh.exe",
    "control.exe", "desktopimgdownldr.exe", "infdefaultinstall.exe", "ieexec.exe",
    "presentationhost.exe", "regsvr32 scrobj.dll", "rundll32 advpack.dll",
    "rundll32 setupapi.dll", "rundll32 shell32.dll", "rundll32 url.dll,fileprotocolhandler",
    "wmic process call create", "wmic /node:", "wmic shadowcopy delete",
    "schtasks /create /sc", "schtasks /change /tn", "sc.exe create",
    "sc.exe config", "msiexec /quiet", "msiexec /qn", "msiexec /i http",
    "installutil /logfile=", "installutil /u", "regasm /codebase",
    "regsvcs /u", "forfiles /p", "msbuild inline task", "msbuild /logger",
    "wbemads", "wbemscripting.swbemlocator", "swbemlocator", "swbemservices",
    "swbemobject", "win32_processstartup", "win32_scheduledjob",
    "register-wmievent", "register-cimprovider", "new-cimsession",
    "get-wmiobject", "get-ciminstance", "invoke-wmimethod", "invoke-cimmethod",
    "commandlineeventconsumer", "activescripteventconsumer", "filtertoconsumerbinding",
    "hkey_current_user\\software\\microsoft\\windows\\currentversion\\run",
    "hkey_local_machine\\software\\microsoft\\windows\\currentversion\\run",
    "currentversion\\runonce", "currentversion\\runservices", "startupapproved",
    "software\\microsoft\\windows\\currentversion\\explorer\\shell folders",
    "software\\microsoft\\windows\\currentversion\\explorer\\user shell folders",
    "system\\currentcontrolset\\services", "system\\currentcontrolset\\control\\session manager",
    "appcertdlls", "appinit_dlls", "image file execution options\\",
    "silentprocessexit\\", "taskcache\\tree", "task scheduler library",
    "winlogon\\notify", "winlogon\\shell", "winlogon\\userinit",
    "browser helper object", "bhom", "shell extensions", "com object hijacking",
    "com hijacking", "dll search order hijacking", "unquoted service path",
    "service imagepath", "scheduled task action", "startup persistence",
    "protecteddata]::unprotect", "cryptunprotectdata", "cryptprotectdata",
    "aesmanaged", "rijndaelmanaged", "tripledesmanaged", "aescng",
    "rijndael", "rfc2898derivebytes", "cryptostream", "cryptoapi",
    "bcrypt", "dpapi", "protecteddata", "frombase64string", "tobase64string",
    "convert.frombase64string", "convert.tobase64string", "frombase64chararray",
    "gzipstream", "deflatestream", "memorystream", "compressionstream",
    "binaryformatter", "binaryreader", "binarywriter", "hex2bin", "bin2hex",
    "charcodeat(", "string.fromcharcode", "string.fromcodepoint",
    "chrw(", "chr(", "ascw(", "strconv", "decodeuricomponent(", "unescape(",
    "rot13", "rot47", "xor encryption", "xor cipher", "-bxor", "-join",
    "-replace", "base64 decode", "base64 encoded", "hex encoded",
    "gzip compressed", "deflate compressed", "obfuscation", "obfuscated string",
    "string concatenation", "concatenate strings", "reverse string",
    "invoke-obfuscation", "confuserex", "smartassembly", "dotfuscator",
    "amsiscanbuffer", "etweventwrite", "patch amsi", "patch etw",
    "disable amsi", "disable etw", "disable script block logging",
    "disable logging", "amsiinitfailed", "amsiutils", "add-mppreference",
    "set-mppreference", "exclusionpath", "exclusionprocess",
    "virtualallocex", "writeprocessmemory", "createremotethread",
    "ntwritevirtualmemory", "ntprotectvirtualmemory", "openprocess",
    "queueuserapc", "setthreadcontext", "resumethread", "mapviewofsection",
    "ntmapviewofsection", "process hollowing", "reflective loading",
    "manual mapping", "dll injection", "process injection", "shellcode loader",
    "credential theft", "browser credential", "password stealer",
    "cookie stealer", "keylogging", "clipboard monitoring", "screen capture",
    "lsass access", "sam dump", "security account manager", "dpapi master key",
    "browser login data", "login data sqlite", "web data sqlite",
    "history sqlite", "cookies sqlite", "local state\\",
    "cobaltstrike", "cobalt strike beacon", "metasploit meterpreter",
    "sliver implant", "havoc demon", "mythic agent", "reverse shell",
    "bind shell", "command and control", "command-and-control",
]

CONTEXT_ONLY_KEYWORDS = {
    "login", "verify", "invoice", "password", "account", "secure", "urgent",
    "payment", "shared document", "view document", "mailbox full", "urgent action",
    "verify-account", "account-verify", "password-reset", "secure-login",
    "update-payment", "payment overdue", "suspended account", "voice message",
}
HIGH_SIGNAL_KEYWORDS = {
    "iex", "iwr", "irm", "invoke-expression", "invoke-command", "invoke-webrequest",
    "invoke-restmethod", "invoke-wmimethod", "invoke-cimmethod", "powershell",
    "powershell.exe", "pwsh", "pwsh.exe", "cmd.exe", "cmd /c", "-enc",
    "-encodedcommand", "-ep bypass", "-executionpolicy bypass", "-w hidden",
    "-windowstyle hidden", "-nop", "mshta", "rundll32", "regsvr32", "wscript",
    "cscript", "certutil", "bitsadmin", "msiexec", "installutil", "regasm",
    "regsvcs", "msbuild", "forfiles", "wmic", "schtasks", "sc.exe", "net.exe",
    "wevtutil", "vssadmin", "bcdedit", "wbadmin", "downloadstring", "downloadfile",
    "start-bitstransfer", "certutil -urlcache", "certutil -decode",
    "bitsadmin /transfer", "bitsadmin /download", "frombase64string",
    "encodedcommand", "net.webclient", "virtualalloc", "virtualprotect",
    "writeprocessmemory", "createremotethread", "ntcreatethreadex", "queueuserapc",
    "getprocaddress", "loadlibrary", "createprocess", "shellexecute", "amsiutils",
    "amsiinitfailed", "disable-realtimemonitoring", "add-mppreference",
    "exclusionpath", "wscript.shell", "shell.application", "activexobject",
    "createobject(", "getobject(", "adodb.stream", "scripting.filesystemobject",
    "win32_process", "win32_eventfilter", "commandlineeventconsumer",
    "activescripteventconsumer", "currentversion\\run", "winlogon\\shell",
    "winlogon\\userinit", "appinit_dlls", "silentprocessexit", "inprocserver32",
    "delegateexecute", "autoopen", "auto_open", "document_open", "workbook_open",
    "shellcode", "meterpreter", "cobalt strike", "beacon", "empire", "sliver",
    "fromcharcode", "atob(", "btoa(", "rot13", "cryptunprotectdata", "cryptdecrypt",
    "cryptencrypt", "cryptostream", "aesmanaged", "rijndaelmanaged", "gzipstream",
    "deflatestream", "memorystream", "obfuscation", "obfuscated", "mimikatz",
    "sekurlsa", "procdump", "lsass", "ntds.dit", "lsadump", "hashdump", "dcsync",
    "kerberoast", "asreproast", "vssadmin delete shadows", "wbadmin delete catalog",
    "bcdedit /set", "wevtutil cl", "clear-eventlog", "auditpol /clear",
    "powershell -enc", "powershell -nop", "powershell -w hidden", "pwsh -enc",
    "pwsh -nop", "scriptblock.create", "scriptblock::create",
    "system.management.automation", "reflection.assembly.load", "marshal.copy",
    "dllimport", "urldownloadtofile", "urldownloadtocachefile",
    "bitsadmin /setnotifycmdline", "certutil -decodehex", "regsvr32 scrobj.dll",
    "rundll32 advpack.dll", "rundll32 setupapi.dll", "wmic process call create",
    "wmic shadowcopy delete", "schtasks /create /sc", "installutil /logfile=",
    "regasm /codebase", "msbuild inline task", "wbemads", "wbemscripting.swbemlocator",
    "swbemservices", "win32_processstartup", "register-wmievent",
    "activescripteventconsumer", "filtertoconsumerbinding", "currentversion\\runonce",
    "currentversion\\runservices", "startupapproved", "appcertdlls",
    "taskcache\\tree", "winlogon\\notify", "com object hijacking",
    "dll search order hijacking", "unquoted service path", "service imagepath",
    "rfc2898derivebytes", "tripledesmanaged", "aescng", "cryptprotectdata",
    "frombase64chararray", "compressionstream", "binaryformatter", "hex2bin",
    "string.fromcharcode", "string.fromcodepoint", "rot47", "xor encryption",
    "xor cipher", "-bxor", "invoke-obfuscation", "confuserex", "smartassembly",
    "dotfuscator", "amsiscanbuffer", "etweventwrite", "patch amsi", "patch etw",
    "disable amsi", "disable etw", "disable script block logging",
    "disable logging", "set-mppreference", "exclusionprocess", "virtualallocex",
    "ntwritevirtualmemory", "ntprotectvirtualmemory", "openprocess",
    "setthreadcontext", "mapviewofsection", "ntmapviewofsection",
    "process hollowing", "reflective loading", "manual mapping", "dll injection",
    "process injection", "shellcode loader", "credential theft",
    "password stealer", "cookie stealer", "keylogging", "lsass access", "sam dump",
    "dpapi master key", "cobaltstrike", "cobalt strike beacon",
    "metasploit meterpreter", "sliver implant", "havoc demon", "mythic agent",
    "reverse shell", "bind shell", "command and control", "command-and-control",
}
CONFUSABLES = {
    "а": "a", "в": "b", "с": "c", "е": "e", "н": "h", "і": "i", "ј": "j",
    "к": "k", "м": "m", "о": "o", "р": "p", "ѕ": "s", "т": "t", "у": "y",
    "х": "x", "ӏ": "l", "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k",
    "ο": "o", "ρ": "p", "τ": "t", "υ": "y", "χ": "x",
}
PROTECTED_BRANDS = (
    "amazon", "american express", "apple", "bank of america", "barclays",
    "binance", "bybit", "capital one", "chase", "citi", "coinbase",
    "discover", "exodus", "facebook", "google", "instagram", "kraken",
    "ledger", "mastercard", "metamask", "microsoft", "netflix", "okx",
    "paypal", "phantom", "santander", "trezor", "trust wallet", "visa",
    "wells fargo",
)
PROTECTED_BRAND_TLDS = {
    "app", "co", "com", "com.au", "co.uk", "io", "net", "org", "uk",
}


def setup_logging_and_autodetect(args: argparse.Namespace) -> dict[str, Any]:
    """Configure console logging and discover local keyword/YARA rule files."""
    global _TERMINAL_SPINNER
    if _TERMINAL_SPINNER is None:
        _TERMINAL_SPINNER = _TerminalSpinner(sys.stderr, sys.stdout)
    handler = _SpinnerAwareHandler(_TERMINAL_SPINNER)
    handler.setFormatter(cli_ui.ConsoleFormatter(_TERMINAL_SPINNER.stream))
    logging.basicConfig(
        level=logging.INFO,
        handlers=[handler],
        force=True,
    )
    script_dir = Path(__file__).resolve().parent
    roots = [Path.cwd(), script_dir]
    keyword_paths: list[Path] = []
    yara_paths: list[Path] = []
    for root in dict.fromkeys(p.resolve() for p in roots):
        keyword_paths.extend(
            path for path in root.glob("*.txt")
            if path.name.casefold() not in {"blueprint.txt", "requirements.txt"}
        )
        keyword_paths.extend(root.glob("config/*.txt"))
        for pattern in ("*.yar", "*.yara", "yara_rules/*.yar", "yara_rules/*.yara"):
            yara_paths.extend(root.glob(pattern))
    missing_keyword_paths = [str(path) for path in keyword_paths if not path.is_file()]
    missing_yara_paths = [str(path) for path in yara_paths if not path.is_file()]
    keyword_paths = list(dict.fromkeys(p.resolve() for p in keyword_paths if p.is_file()))
    yara_paths = list(dict.fromkeys(p.resolve() for p in yara_paths if p.is_file()))
    cli_ui.print_banner(len(keyword_paths), len(yara_paths))
    for path in missing_keyword_paths:
        LOG.error("Keyword file does not exist: %s", path)
    for path in missing_yara_paths:
        LOG.error("YARA file does not exist: %s", path)
    LOG.info("Logging configured at INFO")
    LOG.info("Auto-detected %d keyword file(s) and %d YARA rule file(s)",
             len(keyword_paths), len(yara_paths))

    keywords = list(BUILTIN_KEYWORDS)
    for path in keyword_paths:
        try:
            keywords.extend(
                line.strip() for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            )
            LOG.debug("Loaded keyword list: %s", path)
        except OSError as exc:
            LOG.error("Could not read keyword list %s: %s", path, exc)
    keywords = list(dict.fromkeys(k.casefold() for k in keywords if k.strip()))
    rules: list[Any] = []
    for path in yara_paths:
        try:
            import yara  # type: ignore[import-not-found]

            rules.append({"path": str(path), "compiled": yara.compile(filepath=str(path))})
            LOG.debug("Loaded YARA rules: %s", path)
        except ImportError:
            LOG.warning("YARA rules found but yara-python is not installed")
            break
        except Exception as exc:
            LOG.error("Could not compile YARA file %s: %s", path, exc)
    return {"keywords": keywords, "yara_rules": rules, "keyword_files": [str(p) for p in keyword_paths],
            "yara_files": [str(p) for p in yara_paths],
            "load_errors": missing_keyword_paths + missing_yara_paths}


def _read_prompt(prompt: str, secret: bool = False, preserve_secret: bool = False) -> str | None:
    spinner = _TERMINAL_SPINNER
    if spinner:
        spinner.pause()
    try:
        colored_prompt = cli_ui.colorize(prompt, "cyan", sys.stderr)
        if secret:
            response = getpass.getpass(colored_prompt, stream=sys.stderr)
            return response if preserve_secret else response.strip()
        sys.stderr.write(colored_prompt)
        sys.stderr.flush()
        response = sys.stdin.readline()
        if not response:
            raise EOFError("standard input is closed")
        return response.strip()
    except (EOFError, OSError) as exc:
        LOG.warning("Interactive prompt unavailable; treating it as skipped: %s", exc)
        return None
    finally:
        if spinner:
            spinner.flush_buffered_logs()
            spinner.resume()


def prompt_vt_and_runtime_options(args: argparse.Namespace) -> dict[str, Any]:
    """Resolve optional VT/Gemini settings without prompting in non-interactive runs."""
    try:
        interactive = bool(sys.stdin.isatty() and sys.stderr.isatty())
    except (AttributeError, OSError):
        interactive = False
    mode = "skip"
    if getattr(args, "vt", False) and interactive:
        LOG.info("Prompting for VirusTotal mode")
        LOG.info(
            "Locally-flagged URLs are submitted to VirusTotal for scanning; "
            "VirusTotal may visit them and add them to its shared dataset"
        )
        choice = (_read_prompt(
            "VirusTotal [0 skip / 1 lookups + flagged URL scans (LK) / "
            "2 same + gated file upload (LK-UP)] "
            "(default 0): "
        ) or "").strip().casefold()
        mode_choices = {
            "1": "lookup-and-url-scan", "lk": "lookup-and-url-scan",
            "lookup": "lookup-and-url-scan", "lookup-only": "lookup-and-url-scan",
            "lookup-and-url-scan": "lookup-and-url-scan",
            "2": "lookup-url-scan-and-gated-upload",
            "lk-up": "lookup-url-scan-and-gated-upload",
            "lookup-and-gated-upload": "lookup-url-scan-and-gated-upload",
            "lookup-url-scan-and-gated-upload": "lookup-url-scan-and-gated-upload",
        }
        mode = mode_choices.get(choice, "skip")
        if choice and choice not in mode_choices and choice not in {"0", "skip", "s"}:
            LOG.warning("Unrecognized VirusTotal option; continuing with skip")
    api_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip() or None
    if mode != "skip" and not api_key and interactive:
        LOG.info("Prompting securely for the VirusTotal API key")
        entered_key = _read_prompt(
            "VirusTotal API key (input hidden; type skip or press Enter to skip VT): ",
            secret=True,
        )
        api_key = entered_key if entered_key and entered_key.casefold() != "skip" else None
    if mode != "skip" and not api_key:
        LOG.warning("VirusTotal requested but no API key was provided; skipping lookups")
        vt_skip_reason = "missing_api_key"
        mode = "skip"
    else:
        vt_skip_reason = "not_enabled" if mode == "skip" else None
    upload_allowed = False
    if mode == "lookup-url-scan-and-gated-upload" and interactive:
        LOG.warning(
            "Locally-flagged URLs and eligible files will be sent to VirusTotal; "
            "VirusTotal may visit submitted URLs."
        )
        LOG.info("Prompting for explicit VirusTotal upload consent")
        upload_allowed = (_read_prompt(
            "Allow locally-triggered files without an existing VT report to be uploaded? [y/N]: "
        ) or "").lower() == "y"
    gemini_key = None
    gemini_enabled = False
    gemini_skipped_reason = None
    if args.gemini:
        gemini_key = os.environ.get("GEMINI_API_KEY", "").strip() or None
        gemini_skipped_reason = "missing_api_key" if not gemini_key else None
        if not gemini_key and interactive:
            LOG.info("Prompting securely for the Gemini API key")
            entered_key = _read_prompt(
                "Gemini API key (input hidden; type skip or press Enter to skip Gemini): ",
                secret=True,
            )
            if entered_key and entered_key.casefold() != "skip":
                gemini_key = entered_key
                gemini_skipped_reason = None
            elif entered_key and entered_key.casefold() == "skip":
                gemini_skipped_reason = "user_skipped"
        if not gemini_key:
            LOG.warning("Gemini was requested but no API key was provided; synthesis skipped")
            if gemini_skipped_reason is None:
                gemini_skipped_reason = "missing_api_key"
        else:
            gemini_enabled = True
    mode_description = {
        "skip": "no VirusTotal requests",
        "lookup-and-url-scan": "file-hash lookups plus submission of locally-flagged URLs for scanning",
        "lookup-url-scan-and-gated-upload": (
            "file-hash lookups, locally-flagged URL scans, and separately consented file uploads"
        ),
    }
    LOG.info("VirusTotal mode selected: %s (%s)", mode, mode_description[mode])
    return {"vt_mode": mode, "vt_api_key": api_key, "allow_vt_upload": upload_allowed,
            "interactive": interactive, "gemini_enabled": gemini_enabled,
            "gemini_api_key": gemini_key, "gemini_skipped_reason": gemini_skipped_reason,
            "vt_skip_reason": vt_skip_reason}


def _header_values(msg: Any, name: str) -> list[str]:
    return [str(value) for value in msg.get_all(name, [])]


def parse_received_header(value: str) -> dict[str, Any]:
    """Preserve a Received field and parse clause values without assuming clause order."""
    normalized = re.sub(r"\s+", " ", value.replace("\r", " ").replace("\n", " ")).strip()
    scan_chars = list(normalized)
    comment_depth = 0
    quoted = False
    escaped = False
    for index, character in enumerate(normalized):
        if escaped:
            escaped = False
            if comment_depth or quoted:
                scan_chars[index] = " "
            continue
        if character == "\\" and (comment_depth or quoted):
            escaped = True
            if comment_depth:
                scan_chars[index] = " "
            continue
        if not comment_depth and character == '"':
            quoted = not quoted
        if not quoted and character == "(":
            comment_depth += 1
        elif not quoted and character == ")" and comment_depth:
            comment_depth -= 1
        if comment_depth or quoted:
            scan_chars[index] = " "
    matches = list(RECEIVED_CLAUSE_RE.finditer("".join(scan_chars)))
    clauses: list[dict[str, str]] = []
    for idx, match in enumerate(matches):
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(normalized)
        segment = normalized[match.end():end].split(";", 1)[0].strip()
        clauses.append({"type": match.group(1).lower(), "value": segment})
    return {
        "raw": value,
        "normalized": normalized,
        "clauses": clauses,
        "from": [c["value"] for c in clauses if c["type"] == "from"],
        "by": [c["value"] for c in clauses if c["type"] == "by"],
    }


def _decode_part_text(part: Any) -> str:
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
        if isinstance(content, bytes):
            return content.decode("utf-8", errors="replace")
    except Exception as exc:
        LOG.debug("MIME text decode fallback: %s", exc)
    raw = part.get_payload(decode=True) or b""
    return raw.decode(part.get_content_charset() or "utf-8", errors="replace")


def _decode_header_text(value: str | None) -> str:
    if not value:
        return ""
    decoded: list[str] = []
    try:
        chunks = decode_header(value)
    except (LookupError, UnicodeError, ValueError):
        return value
    for chunk, charset in chunks:
        if isinstance(chunk, bytes):
            try:
                decoded.append(chunk.decode(charset or "ascii", errors="replace"))
            except LookupError:
                decoded.append(chunk.decode("utf-8", errors="replace"))
        else:
            decoded.append(chunk)
    return "".join(decoded)


def _nested_rfc822_messages(part: Any) -> tuple[list[Any], list[bytes]]:
    payload = part.get_payload()
    if isinstance(payload, list):
        children = []
        raw_messages = []
        for child in payload:
            if not hasattr(child, "raw_items"):
                continue
            child_headers = list(child.raw_items())
            child_payload = child.get_payload()
            if child_headers:
                children.append(child)
                raw_messages.append(child.as_bytes(policy=policy.default))
                continue
            raw = None
            if str(part.get("Content-Transfer-Encoding", "")).lower() == "base64" and isinstance(child_payload, str):
                try:
                    raw = base64.b64decode(re.sub(r"\s+", "", child_payload), validate=True)
                except ValueError as exc:
                    LOG.warning("Could not decode base64 forwarded message: %s", exc)
            elif isinstance(child_payload, str):
                raw = child_payload.encode("utf-8", errors="replace")
            if raw:
                try:
                    children.append(BytesParser(policy=policy.default).parsebytes(raw))
                    raw_messages.append(raw)
                except Exception as exc:
                    LOG.warning("Could not parse forwarded message: %s", exc)
        return children, raw_messages
    raw = part.get_payload(decode=True)
    if raw is None and isinstance(payload, str):
        raw = payload.encode("utf-8", errors="replace")
    if not raw:
        return [], []
    try:
        return [BytesParser(policy=policy.default).parsebytes(raw)], [raw]
    except Exception as exc:
        LOG.warning("Could not parse forwarded message: %s", exc)
        return [], []


def _walk_message(msg: Any, depth: int, max_depth: int, attachments: list[dict[str, Any]]) -> dict[str, Any]:
    headers: dict[str, Any] = {}
    for key, value in msg.raw_items():
        headers.setdefault(key, []).append(str(value))
    received = [parse_received_header(v) for v in _header_values(msg, "Received")]
    node: dict[str, Any] = {
        "depth": depth,
        "headers": headers,
        "received": received,
        "text_bodies": [],
        "html_bodies": [],
        "forwarded_messages": [],
    }
    if depth > max_depth:
        node["parse_note"] = f"Nested message depth limit ({max_depth}) reached"
        return node
    if msg.get_content_type().lower() == "message/rfc822":
        nested, _ = _nested_rfc822_messages(msg)
        for child in nested:
            node["forwarded_messages"].append(
                _walk_message(child, depth + 1, max_depth, attachments)
            )
        if not nested:
            node["parse_note"] = "message/rfc822 part contained no parseable forwarded message"
        return node

    parts = list(msg.iter_parts()) if msg.is_multipart() else [msg]
    for part in parts:
        ctype = part.get_content_type().lower()
        disposition = part.get_content_disposition()
        filename = part.get_filename()
        if ctype == "message/rfc822":
            nested, raw_messages = _nested_rfc822_messages(part)
            if disposition == "attachment" or filename:
                for raw in raw_messages:
                    name = filename or f"forwarded_message_{len(attachments) + 1}.eml"
                    attachments.append({
                        "filename": name,
                        "content_type": ctype,
                        "size": len(raw),
                        "sha256": hashlib.sha256(raw).hexdigest(),
                        "data": raw,
                        "message_depth": depth,
                    })
            for child in nested:
                node["forwarded_messages"].append(_walk_message(child, depth + 1, max_depth, attachments))
            continue
        if part.is_multipart():
            sub = _walk_message(part, depth, max_depth, attachments)
            node["text_bodies"].extend(sub["text_bodies"])
            node["html_bodies"].extend(sub["html_bodies"])
            node["forwarded_messages"].extend(sub["forwarded_messages"])
            continue
        if disposition == "attachment" or filename:
            data = part.get_payload(decode=True) or b""
            attachments.append({
                "filename": filename or f"attachment_{len(attachments) + 1}.bin",
                "content_type": ctype,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "data": data,
                "message_depth": depth,
            })
        elif ctype in ("text/plain", "text/html"):
            text = _decode_part_text(part)
            node["html_bodies" if ctype == "text/html" else "text_bodies"].append(text)
    return node


def parse_eml_resilient(eml_path: str | Path, max_depth: int = 10) -> dict[str, Any]:
    """Parse an RFC 5322 message and recursively collect MIME bodies and attachments."""
    path = Path(eml_path).expanduser()
    if path.suffix.lower() != ".eml":
        LOG.warning("Input extension is %r, not .eml; attempting email parsing", path.suffix)
    LOG.info("Parsing email message: %s", path)
    with path.open("rb") as stream:
        msg = BytesParser(policy=policy.default).parse(stream)
    attachments: list[dict[str, Any]] = []
    tree = _walk_message(msg, 0, max_depth, attachments)
    LOG.info("Parsed message; found %d attachment(s) and %d forwarded message(s)",
             len(attachments), len(tree["forwarded_messages"]))
    return {"path": str(path.resolve()), "tree": tree, "attachments": attachments}


def _flatten_messages(root: dict[str, Any]) -> list[dict[str, Any]]:
    messages = [root]
    for child in root.get("forwarded_messages", []):
        messages.extend(_flatten_messages(child))
    return messages


def _ip_scope(value: str) -> str | None:
    try:
        address = ipaddress.ip_address(value.strip("[](),;"))
    except ValueError:
        return None
    if address.is_unspecified:
        return "unspecified"
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link-local"
    if address.is_multicast:
        return "multicast"
    if address.is_reserved or any(address in network for network in IP_DOCUMENTATION_NETWORKS):
        return "reserved"
    if address.is_private:
        return "private"
    if not address.is_global:
        return "reserved"
    return "public"


def _extract_ips(text: str) -> list[str]:
    found = IPV4_RE.findall(text) + IPV6_RE.findall(text)
    result: list[str] = []
    for value in found:
        try:
            normalized = str(ipaddress.ip_address(value))
        except ValueError:
            continue
        if normalized not in result:
            result.append(normalized)
    return result


def _collect_header_and_body_text(tree: dict[str, Any]) -> list[str]:
    blobs: list[str] = []
    for node in _flatten_messages(tree):
        for values in node.get("headers", {}).values():
            blobs.extend(values)
        blobs.extend(node.get("text_bodies", []))
        blobs.extend(node.get("html_bodies", []))
    return blobs


def _normalize_lure_text(text: str) -> str:
    """Normalize content and reduce mixed-script tokens to a matching skeleton."""
    decoded = html_lib.unescape(text or "")
    decoded = re.sub(r"(?is)<(script|style)\b[^>]*>.*?</\1\s*>", " ", decoded)
    decoded = re.sub(r"(?is)<[^>]+>", " ", decoded)
    decoded = html_lib.unescape(decoded)
    decoded = unicodedata.normalize("NFKC", decoded).casefold()

    def normalize_confusables(match: re.Match[str]) -> str:
        word = match.group(0)
        scripts = {
            _unicode_script(character)
            for character in word
            if _unicode_script(character) in {"LATIN", "CYRILLIC", "GREEK"}
        }
        if len(scripts) < 2:
            return word
        return "".join(CONFUSABLES.get(character, character) for character in word)

    decoded = re.sub(r"\w+", normalize_confusables, decoded, flags=re.UNICODE)
    return re.sub(r"\s+", " ", decoded).strip()


def _identity_tokens(text: str) -> list[str]:
    normalized = _normalize_lure_text(text)
    return list(dict.fromkeys(
        token for token in re.findall(r"[^\W_]{3,}", normalized, flags=re.UNICODE)
        if any(character.isalpha() for character in token)
    ))


def _protected_brand_claims(text: str) -> list[str]:
    normalized = _normalize_lure_text(text)
    claims = []
    for brand in PROTECTED_BRANDS:
        words = brand.split()
        pattern = r"[-.\s]*".join(re.escape(word) for word in words)
        if re.search(rf"(?<![a-z0-9]){pattern}(?![a-z0-9])", normalized):
            claims.append(brand)
    return claims


def _identity_tokens_match(left: str, right: str) -> bool:
    if len(left) < 4 or len(right) < 4:
        return left == right
    return (
        left == right
        or left in right
        or right in left
        or SequenceMatcher(None, left, right).ratio() >= 0.8
    )


def _lure_match_snippets(normalized_text: str, patterns: list[re.Pattern[str]],
                          limit: int = 12) -> list[dict[str, str]]:
    snippets: list[dict[str, str]] = []
    seen: set[str] = set()
    for pattern in patterns:
        for match in pattern.finditer(normalized_text):
            snippet = normalized_text[max(0, match.start() - 55):min(len(normalized_text), match.end() + 55)]
            snippet = re.sub(r"\s+", " ", snippet).strip()
            key = match.re.pattern
            if snippet and key not in seen:
                seen.add(key)
                snippets.append({
                    "match": match.group(0)[:160],
                    "snippet": snippet[:220],
                })
                if len(snippets) >= limit:
                    return snippets
    return snippets


def _analyze_lure_social_engineering(
    parsed: dict[str, Any], headers: dict[str, Any],
) -> dict[str, Any]:
    """Score dynamic language-independent pressure, value, action, and script signals."""
    messages = _flatten_messages(parsed["tree"])
    primary = messages[0] if messages else {"headers": {}, "text_bodies": [], "html_bodies": []}
    subject = _decode_header_text(_first_header(primary, "Subject"))
    display_name = headers.get("header_alignment", {}).get("display_name") or ""
    body_parts = primary.get("text_bodies", []) + primary.get("html_bodies", [])
    source_text = " ".join([subject, display_name, *body_parts])
    normalized_text = _normalize_lure_text(source_text)
    urgency_patterns = [
        re.compile(
            r"\b(?:urgent(?:ly)?|immediately|asap|final\s+notice|last\s+chance|"
            r"limited[-\s]+time|act\s+now|hurry)\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(?:expires?|expiring|due|deadline)\b.{0,32}\b(?:today|tonight|soon|"
            r"within\s+\d{1,3}\s+(?:minutes?|hours?|days?)|"
            r"in\s+\d{1,3}\s+(?:minutes?|hours?|days?)|"
            r"by\s+\d{1,2}[/-]\d{1,2})\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\bwithin\s+\d{1,3}\s+(?:minutes?|hours?|days?)\b|"
            r"\b\d{1,3}\s+(?:minutes?|hours?|days?)\s+(?:left|remaining|only)\b",
            re.IGNORECASE,
        ),
    ]
    urgency_matches = _lure_match_snippets(normalized_text, urgency_patterns)

    value_matches: list[dict[str, str]] = []
    number_pattern = re.compile(r"(?<!\w)\d(?:[\d,.\u00a0 ]{0,24}\d)?(?!\w)")
    for match in number_pattern.finditer(normalized_text):
        context = normalized_text[max(0, match.start() - 4):min(len(normalized_text), match.end() + 4)]
        currency_or_rate = "%" in context or any(
            unicodedata.category(character) == "Sc" for character in context
        )
        if currency_or_rate:
            value_matches.append({
                "match": match.group(0)[:160],
                "snippet": context[:220],
            })
            if len(value_matches) >= 12:
                break

    financial_claim_matches = _lure_match_snippets(normalized_text, [
        re.compile(
            r"\b(?:claim|unlock|receive|get|earn|win|collect|redeem|activate|deposit)\b"
            r".{0,80}\b(?:crypto(?:currency)?|tokens?|usdt|airdrops?|bonuses?|rewards?)\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(?:crypto(?:currency)?|tokens?|usdt|airdrops?|bonuses?|rewards?)\b"
            r".{0,80}\b(?:claim|unlock|receive|get|earn|win|collect|redeem|activate|deposit)\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(?:deposit|wallet)\b.{0,48}\b(?:bonus|reward|claim|airdrop|tokens?|usdt)\b|"
            r"\b(?:bonus|reward|airdrop|tokens?|usdt)\b.{0,48}\b(?:deposit|wallet)\b",
            re.IGNORECASE,
        ),
    ])
    wallet_security_matches = _lure_match_snippets(normalized_text, [
        re.compile(
            r"\b(?:wallet|account)\b.{0,120}\b"
            r"(?:security|vulnerabilit\w*|compromis\w*|breach|alert|"
            r"unauthori[sz]ed\s+access|suspicious\s+activity|at\s+risk)\b|"
            r"\b(?:security|vulnerabilit\w*|compromis\w*|breach|alert|"
            r"unauthori[sz]ed\s+access|suspicious\s+activity|at\s+risk)\b"
            r".{0,120}\b(?:wallet|account)\b",
            re.IGNORECASE,
        ),
    ])
    account_security_event = (
        r"compromis\w*|hack\w*|breach|unauthori[sz]ed|"
        r"suspicious\s+(?:login|sign[\s-]*in|activity|access)|"
        r"unrecogn(?:ized|ised)\s+(?:login|sign[\s-]*in|access)|"
        r"new\s+(?:login|sign[\s-]*in|device|location)|"
        r"(?:log|iog|l0g)[\s-]*in|sign[\s-]*in"
    )
    account_security_matches = _lure_match_snippets(normalized_text, [
        re.compile(
            rf"\b(?:account|profile)\b.{{0,90}}\b(?:{account_security_event})\b|"
            rf"\b(?:{account_security_event})\b.{{0,90}}\b(?:account|profile)\b",
            re.IGNORECASE,
        ),
    ])
    wallet_transfer_matches = _lure_match_snippets(normalized_text, [
        re.compile(
            r"\b(?:create|open|generate|set\s+up)\b.{0,40}\b"
            r"(?:new\s+)?wallet\b|\b(?:transfer|move|send)\b.{0,60}\b"
            r"(?:funds?|balance|assets?|crypto|tokens?|wallet)\b|"
            r"\b(?:funds?|balance|assets?|crypto|tokens?)\b.{0,60}\b"
            r"(?:transfer|move|send)\b",
            re.IGNORECASE,
        ),
    ])
    security_notice_present = bool(
        wallet_security_matches
        or re.search(r"\b(?:security|account|wallet)\b", normalized_text)
    )
    external_chat_support_matches = (
        _lure_match_snippets(normalized_text, [
            re.compile(
                r"\bt\.me/[a-z0-9_/-]+\b|(?<!\w)@[a-z0-9_.-]*(?:support|help)\b",
                re.IGNORECASE,
            ),
        ])
        if security_notice_present else []
    )

    html_bodies = primary.get("html_bodies", [])
    html_action_count = sum(
        len(re.findall(pattern, body, re.IGNORECASE))
        for body in html_bodies
        for pattern in (
            r"<a\b[^>]*\bhref\s*=",
            r"<button\b",
            r"<form\b[^>]*\baction\s*=",
        )
    )
    plain_links = sum(
        len(extract_urls([body]))
        for body in primary.get("text_bodies", [])
    )
    action_count = html_action_count or plain_links
    action_matches = ([{
        "match": "HTML action elements",
        "snippet": f"{action_count} anchor, button, or form action element(s)",
    }] if html_action_count else [{
        "match": "Plain-text links",
        "snippet": f"{plain_links} link(s) in plain-text content",
    }] if plain_links else [])

    mixed_script_matches: list[dict[str, str]] = []
    for match in re.finditer(r"\w+", source_text, flags=re.UNICODE):
        scripts = sorted({
            _unicode_script(character)
            for character in match.group(0)
            if _unicode_script(character) not in {"COMMON", "OTHER"}
        })
        if len(scripts) > 1:
            mixed_script_matches.append({
                "match": match.group(0)[:160],
                "snippet": f"One token mixes writing systems: {', '.join(scripts)}",
            })
            if len(mixed_script_matches) >= 12:
                break

    topic_present = bool(
        value_matches or financial_claim_matches or wallet_security_matches
        or account_security_matches or wallet_transfer_matches
        or external_chat_support_matches
    )
    urgency_present = bool(urgency_matches)
    action_present = bool(action_matches)
    mixed_script_present = bool(mixed_script_matches)
    special_lure_present = bool(
        wallet_security_matches or account_security_matches
        or wallet_transfer_matches or external_chat_support_matches
    )

    list_header_present = any(
        _first_header(primary, name)
        for name in ("List-Unsubscribe", "List-Id")
    )
    from_domain = headers.get("header_alignment", {}).get("from_domain")
    routing_domains = [
        _domain_from_email(_first_header(primary, "Return-Path")),
        _domain_from_email(_first_header(primary, "Sender")),
    ]
    newsletter_route_mismatch = bool(
        list_header_present
        and from_domain
        and any(
            route_domain
            and not _organizationally_aligned(from_domain, route_domain)
            for route_domain in routing_domains
        )
    )
    auth = headers.get("authentication_results", {})
    auth_failure_observed = any(
        item.get("result") in {"fail", "softfail", "permerror"}
        for method in ("spf", "dkim", "dmarc")
        for item in auth.get(method, [])
    )
    strong_lure_pattern = bool(
        mixed_script_present
        or special_lure_present
        or (
            financial_claim_matches
            and (action_present or urgency_present)
        )
        or (action_present and (topic_present or urgency_present))
        or (topic_present and urgency_present)
    )
    newsletter_routing_exemption = bool(
        newsletter_route_mismatch
        and not auth_failure_observed
        and not strong_lure_pattern
    )

    mismatch_reasons: list[dict[str, str]] = []
    header_mismatches = headers.get("header_domain_mismatches", [])
    live_spf_status = str(
        headers.get("spf_dns_evaluation", {}).get("status", "")
    ).casefold()
    live_spf_genuine_failure = live_spf_status in {"fail", "softfail", "permerror"}
    if not live_spf_genuine_failure:
        header_mismatches = [
            item for item in header_mismatches
            if item.get("field") != "Return-Path"
        ]
    if newsletter_routing_exemption:
        header_mismatches = [
            item for item in header_mismatches
            if item.get("field") != "Return-Path"
        ]
    if header_mismatches:
        mismatch_reasons.append({
            "reason": "sender header domain mismatch",
            "snippet": "; ".join(
                f"{item.get('field', '')}: {item.get('other_domain', '')}"
                for item in header_mismatches[:4]
            )[:220],
        })
    if headers.get("header_alignment", {}).get("suspicious_display_name_domain_discrepancy"):
        authenticated_sender = _authentication_is_aligned(
            auth, headers.get("header_alignment", {})
        )
        if (
            not newsletter_routing_exemption
            and (
                not authenticated_sender
                or (topic_present and urgency_present and action_present)
                or mixed_script_present
            )
        ):
            mismatch_reasons.append({
                "reason": "display name claims an unrelated sender brand",
                "snippet": str(headers["header_alignment"].get("display_name", ""))[:220],
            })

    thread_context_present = any(
        _first_header(primary, name)
        for name in ("In-Reply-To", "References", "Thread-Index")
    )
    if thread_context_present and header_mismatches:
        mismatch_reasons.append({
            "reason": "thread context contains sender/header mismatch",
            "snippet": subject[:220],
        })

    context_matches = mismatch_reasons[:12]
    context_present = bool(context_matches)

    triggered: list[dict[str, Any]] = []
    if value_matches or financial_claim_matches:
        triggered.append({
            "rule": "lure_topic",
            "points": 5 if financial_claim_matches else 3,
            "matches": value_matches + financial_claim_matches,
        })
    if wallet_security_matches:
        triggered.append({
            "rule": "wallet_security_lure",
            "points": 5,
            "matches": wallet_security_matches,
        })
    if account_security_matches:
        triggered.append({
            "rule": "account_security_lure",
            "points": 5,
            "matches": account_security_matches,
        })
    if wallet_transfer_matches:
        triggered.append({
            "rule": "wallet_fund_transfer_lure",
            "points": 6,
            "matches": wallet_transfer_matches,
        })
    if external_chat_support_matches:
        triggered.append({
            "rule": "external_chat_support_lure",
            "points": 5,
            "matches": external_chat_support_matches,
        })
    if urgency_present:
        triggered.append({"rule": "urgency_deadline", "points": 3, "matches": urgency_matches})
    if action_present:
        triggered.append({"rule": "action_prompt", "points": 3, "matches": action_matches})
    if context_present:
        triggered.append({"rule": "context_mismatch", "points": 5, "matches": context_matches})
    if mixed_script_present:
        triggered.append({
            "rule": "mixed_script_text",
            "points": 8,
            "matches": mixed_script_matches,
        })

    combo_rules: list[dict[str, Any]] = []
    wallet_lure_combo = bool(
        (wallet_security_matches and (wallet_transfer_matches or external_chat_support_matches))
        or (wallet_transfer_matches and external_chat_support_matches)
    )
    if (
        action_present and (topic_present or urgency_present or context_present or mixed_script_present)
    ) or wallet_lure_combo:
        combo_rules.append({
            "rule": "lure_structure_combo",
            "points": 3,
            "reason": "value, time-pressure, action, identity, wallet, or external-support signals co-occur",
        })

    subrule_points = sum(int(item["points"]) for item in triggered)
    combo_points = sum(int(item["points"]) for item in combo_rules)
    if (
        topic_present
        and not special_lure_present
        and not financial_claim_matches
        and not (urgency_present or action_present or context_present or mixed_script_present)
    ):
        subrule_points = min(subrule_points, 2)
    if action_present and not (
        topic_present or urgency_present or context_present or mixed_script_present
    ):
        subrule_points = min(subrule_points, 1)
    group_points = min(18, subrule_points + combo_points)
    triggered_lure = bool(
        mixed_script_present
        or financial_claim_matches
        or account_security_matches
        or (action_present and (topic_present or urgency_present or context_present))
        or (topic_present and urgency_present)
        or (context_present and (topic_present or urgency_present))
        or wallet_lure_combo
    )
    return {
        "normalized_text": normalized_text[:5000],
        "triggered_sub_rules": triggered,
        "combo_rules": combo_rules,
        "sub_rule_points": subrule_points,
        "combo_points": combo_points,
        "group_points": group_points,
        "triggered": triggered_lure,
    }

def _first_header(node: dict[str, Any], name: str) -> str | None:
    values = next(
        (items for key, items in node.get("headers", {}).items() if key.casefold() == name.casefold()),
        [],
    )
    return values[0] if values else None


def _email_address(value: str | None) -> str | None:
    if not value:
        return None
    addresses = getaddresses([value])
    return addresses[0][1].lower() if addresses and addresses[0][1] else None


def _domain_from_email(value: str | None) -> str | None:
    address = _email_address(value)
    if not address or "@" not in address:
        return None
    domain = address.rsplit("@", 1)[-1].lower().strip(".")
    try:
        return domain.encode("idna").decode("ascii")
    except UnicodeError:
        return domain


def _organizational_domain(host: str | None) -> str | None:
    """Return a bounded registrable-domain approximation without relying on network data."""
    if not host:
        return None
    normalized = str(host).strip().rstrip(".").casefold()
    try:
        normalized = normalized.encode("idna").decode("ascii").casefold()
    except UnicodeError:
        pass
    if not normalized or normalized.startswith("["):
        return None
    labels = [label for label in normalized.split(".") if label]
    if len(labels) < 2:
        return normalized
    second_level = labels[-2]
    multi_label_suffixes = {
        "ac", "co", "com", "edu", "gov", "net", "nom", "org",
        "or", "ne", "go", "mil",
    }
    if len(labels) >= 3 and second_level in multi_label_suffixes:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _organizationally_aligned(left: str | None, right: str | None) -> bool:
    if not left or not right:
        return False
    left = str(left).strip().rstrip(".").casefold()
    right = str(right).strip().rstrip(".").casefold()
    if left == right:
        return True
    left_org = _organizational_domain(left)
    right_org = _organizational_domain(right)
    return bool(left_org and right_org and left_org == right_org)


def _header_mismatches(headers: dict[str, Any]) -> list[dict[str, Any]]:
    from_value = headers.get("From") or headers.get("from")
    sender_domain = _domain_from_email(from_value)
    parsed_from = getaddresses([from_value]) if from_value else []
    missing_sender_display_domain = bool(
        not sender_domain
        and parsed_from
        and parsed_from[0][0].strip()
    )
    results = []
    for field, key in (("Reply-To", "reply_to"), ("Return-Path", "return_path")):
        value = headers.get(field) or headers.get(key)
        address_domain = _domain_from_email(value)
        aligned = _organizationally_aligned(sender_domain, address_domain)
        if address_domain and (
            (sender_domain and not aligned) or missing_sender_display_domain
        ):
            results.append({"field": field, "from_domain": sender_domain, "other_domain": address_domain})
    return results


def _return_path_spf_txt_verified(
    headers: dict[str, Any], auth: dict[str, list[dict[str, str]]],
) -> bool:
    """Verify a Return-Path relay by explicit domain boundaries in From SPF/TXT data."""
    auth_all_pass = all(
        any(item.get("result") == "pass" for item in auth.get(method, []))
        and not any(
            item.get("result") in {"fail", "softfail", "permerror", "temperror"}
            for item in auth.get(method, [])
        )
        for method in ("spf", "dkim", "dmarc")
    )
    if not auth_all_pass:
        return False
    mismatch = next(
        (
            item for item in headers.get("header_domain_mismatches", [])
            if item.get("field") == "Return-Path"
        ),
        None,
    )
    if not mismatch:
        return False
    spf = headers.get("spf_dns_evaluation", {})
    relay_domain = str(mismatch.get("other_domain", "")).strip().rstrip(".").casefold()
    if not relay_domain:
        return False
    candidates = {relay_domain}
    organizational = _organizational_domain(relay_domain)
    if organizational:
        candidates.add(organizational)

    record_texts: list[str] = []
    for record in spf.get("records", []) if isinstance(spf.get("records", []), list) else []:
        if not isinstance(record, dict):
            continue
        for value in record.get("records", []) if isinstance(record.get("records", []), list) else []:
            if isinstance(value, str):
                record_texts.append(value)
        if record.get("domain"):
            record_texts.append(str(record["domain"]))
    for evaluation in spf.get("evaluations", []) if isinstance(spf.get("evaluations", []), list) else []:
        if isinstance(evaluation, dict) and evaluation.get("ip"):
            record_texts.append(str(evaluation["ip"]))

    for candidate in candidates:
        escaped = re.escape(candidate)
        pattern = re.compile(
            rf"(?<![a-z0-9.-])(?:{escaped})(?![a-z0-9.-])",
            re.IGNORECASE,
        )
        if any(pattern.search(text) for text in record_texts):
            return True
    return False


def _header_alignment(headers: dict[str, Any]) -> dict[str, Any]:
    from_value = headers.get("From") or headers.get("from")
    from_address = _email_address(from_value)
    from_domain = _domain_from_email(from_value)
    display_name = None
    if from_value:
        parsed_addresses = getaddresses([from_value])
        display_name = (
            _decode_header_text(parsed_addresses[0][0]).strip()
            if parsed_addresses else None
        )
    mismatches = _header_mismatches(headers)
    display_tokens = _identity_tokens(display_name or "")
    organizational_domain = _organizational_domain(from_domain) or from_domain or ""
    domain_tokens = {
        token for token in re.findall(r"[a-z0-9]+", organizational_domain.casefold())
        if len(token) >= 4 and not token.isdigit()
    }
    shared_tokens = sorted(
        token for token in display_tokens
        if any(_identity_tokens_match(token, domain_token) for domain_token in domain_tokens)
    )
    mismatched_tokens = [
        token for token in display_tokens if token not in shared_tokens
    ]
    claimed_brands = _protected_brand_claims(display_name or "")
    sender_domain_tokens = _identity_tokens(organizational_domain)
    mismatched_brands = any(
        not any(
            _identity_tokens_match(
                re.sub(r"[^a-z0-9]", "", brand), domain_token
            )
            for domain_token in sender_domain_tokens
        )
        for brand in claimed_brands
    )
    suspicious_display_name = bool(
        (display_tokens and domain_tokens and not shared_tokens)
        or bool(display_name and not from_domain)
        or mismatched_brands
    )
    if mismatches or suspicious_display_name:
        status = "mismatch"
    elif not from_domain:
        status = "not_assessed"
    elif not display_name:
        status = "no_display_name"
    elif shared_tokens:
        status = "aligned"
    elif display_tokens and domain_tokens:
        status = "mismatch"
    else:
        status = "not_verifiable"
    return {
        "from_address": from_address,
        "from_domain": from_domain,
        "reply_to_domain": _domain_from_email(headers.get("Reply-To") or headers.get("reply_to")),
        "return_path_domain": _domain_from_email(headers.get("Return-Path") or headers.get("return_path")),
        "domain_mismatches": mismatches,
        "display_name": display_name,
        "display_name_domain_tokens": shared_tokens,
        "display_name_brand_claims": display_tokens,
        "display_name_brand_domain_mismatches": mismatched_tokens,
        "suspicious_display_name_domain_discrepancy": suspicious_display_name,
        "status": status,
    }


def _auth_results(values: list[str]) -> dict[str, list[dict[str, str]]]:
    parsed: dict[str, list[dict[str, str]]] = {"spf": [], "dkim": [], "dmarc": []}
    for header in values:
        for method, result in re.findall(
            r"(?i)\b(spf|dkim|dmarc)\s*=\s*([a-z0-9_-]+)", header
        ):
            parsed[method.lower()].append({"result": result.lower(), "header": header})
    return parsed


def _header_spf_dkim_pass(auth: dict[str, list[dict[str, str]]]) -> bool:
    """Require passing SPF and DKIM without any authentication failure in either."""
    for method in ("spf", "dkim"):
        entries = auth.get(method, [])
        if not any(item.get("result") == "pass" for item in entries):
            return False
        if any(
            item.get("result") in {"fail", "softfail", "permerror", "temperror"}
            for item in entries
        ):
            return False
    return True


def _authentication_is_aligned(
    auth: dict[str, list[dict[str, str]]], alignment: dict[str, Any],
) -> bool:
    hard_failures = {"fail", "softfail", "permerror"}
    if any(
        item.get("result") in hard_failures
        for method in ("spf", "dkim", "dmarc")
        for item in auth.get(method, [])
    ):
        return False
    if any(item.get("result") == "pass" for item in auth.get("dmarc", [])):
        return True
    return (
        _header_spf_dkim_pass(auth)
        and alignment.get("status") == "aligned"
    )


def analyze_headers_and_spf(
    parsed: dict[str, Any], batch_dns_cache: dict[tuple[str, str], Any] | None = None,
) -> dict[str, Any]:
    """Collect header variants, Received hops, authentication results, and live SPF."""
    messages = _flatten_messages(parsed["tree"])
    records: list[dict[str, Any]] = []
    for index, node in enumerate(messages):
        headers = node["headers"]
        records.append({
            "message_depth": node["depth"],
            "all_headers": headers,
            "from": _first_header(node, "From"),
            "to": _first_header(node, "To"),
            "reply_to": _first_header(node, "Reply-To"),
            "return_path": _first_header(node, "Return-Path"),
            "subject": _first_header(node, "Subject"),
            "date": _first_header(node, "Date"),
            "message_id": _first_header(node, "Message-ID"),
            "received": node.get("received", []),
            "authentication_results": _header_values_from_node(node, "Authentication-Results"),
        })
    primary = records[0] if records else {}
    received_ip_sources: list[dict[str, Any]] = []
    received_host_sources: list[dict[str, Any]] = []
    host_resolution_cache: dict[str, list[str]] = {}
    for record in records:
        for hop_index, hop in enumerate(record.get("received", [])):
            for clause in hop.get("clauses", []):
                if clause["type"] in ("from", "by"):
                    literal_ips = _extract_ips(clause["value"])
                    for ip in literal_ips:
                        received_ip_sources.append({
                            "ip": ip, "scope": _ip_scope(ip), "clause": clause["type"],
                            "value": clause["value"], "hop_index": hop_index,
                            "message_depth": record["message_depth"],
                        })
                    if clause["type"] == "from":
                        first_token = re.split(r"[\s\[\](),;]", clause["value"].strip(), maxsplit=1)[0]
                        hostname = first_token.strip("<>'\"").split(":", 1)[0].rstrip(".").lower()
                        try:
                            hostname = hostname.encode("idna").decode("ascii")
                        except UnicodeError:
                            hostname = ""
                        if "." in hostname and not _ip_scope(hostname):
                            resolved_ips = []
                            resolution_status = "skipped_literal_ip_present" if literal_ips else "not_attempted"
                            if not literal_ips:
                                if hostname not in host_resolution_cache and len(host_resolution_cache) < 20:
                                    host_resolution_cache[hostname] = list(dict.fromkeys(
                                        address
                                        for kind in ("A", "AAAA")
                                        for address in _cached_dns_records(
                                            hostname, kind, batch_dns_cache
                                        )[0]
                                    ))
                                    resolution_status = "queried"
                                elif hostname in host_resolution_cache:
                                    resolution_status = "cached"
                                else:
                                    resolution_status = "limit_reached"
                                resolved_ips = host_resolution_cache.get(hostname, [])
                                for ip in resolved_ips:
                                    received_ip_sources.append({
                                        "ip": ip, "scope": _ip_scope(ip), "clause": "from",
                                        "value": clause["value"], "hop_index": hop_index,
                                        "message_depth": record["message_depth"],
                                        "resolved_from_host": hostname,
                                    })
                            received_host_sources.append({
                                "hostname": hostname, "resolved_ips": resolved_ips,
                                "resolution_status": resolution_status,
                                "hop_index": hop_index, "message_depth": record["message_depth"],
                            })
    auth_values = list(primary.get("authentication_results", []))
    auth = _auth_results(auth_values)
    sender_domain = _domain_from_email(primary.get("return_path")) or _domain_from_email(primary.get("from"))
    sending_ips = list(dict.fromkeys(
        item["ip"] for item in received_ip_sources
        if item["message_depth"] == 0
        and item["clause"] == "from" and item["scope"] == "public"
    ))
    spf = evaluate_spf(
        sender_domain, sending_ips, dns_cache=batch_dns_cache
    ) if sender_domain else {
        "domain": None, "status": "not_evaluated", "reason": "No sender/return-path domain found",
        "records": [], "evaluations": [],
    }
    if spf["status"] == "temperror":
        query_status = spf.get("dns_query_status", {})
        LOG.warning(
            "ENRICHMENT SPF DNS INCONCLUSIVE "
            "(%s; resolver=%s; public DNS tried=%s; check network/DNS availability)",
            query_status.get("status", "lookup error"),
            query_status.get("resolver", "system resolver"),
            ", ".join(query_status.get("nameservers", [])) or "not available",
        )
    else:
        LOG.info("ENRICHMENT SPF DNS RESULT: %s", str(spf["status"]).upper())
    mismatch = _header_mismatches(primary)
    live_spf_status_for_alignment = str(spf.get("status", "")).casefold()
    live_spf_inconclusive_for_alignment = live_spf_status_for_alignment in {
        "inconclusive", "permerror", "temperror", "temporary_error",
        "timeout", "lookup_error", "unavailable", "not_evaluated",
    }
    if live_spf_inconclusive_for_alignment and _header_spf_dkim_pass(auth):
        mismatch = [
            item for item in mismatch
            if item.get("field") != "Return-Path"
        ]
    return_path_spf_txt_verified = False
    live_spf_genuine_failure = live_spf_status_for_alignment in {
        "fail", "softfail",
    }
    relay_mismatch = next(
        (item for item in mismatch if item.get("field") == "Return-Path"),
        None,
    )
    if relay_mismatch and not live_spf_genuine_failure:
        cache_key = (
            "__return_path_spf_txt_verified__",
            str(relay_mismatch.get("from_domain", "")).casefold(),
            str(relay_mismatch.get("other_domain", "")).casefold(),
        )
        if batch_dns_cache is not None and cache_key in batch_dns_cache:
            return_path_spf_txt_verified = bool(batch_dns_cache[cache_key])
        else:
            return_path_spf_txt_verified = _return_path_spf_txt_verified(
                {
                    **primary,
                    "header_domain_mismatches": mismatch,
                    "spf_dns_evaluation": spf,
                },
                auth,
            )
            if batch_dns_cache is not None:
                batch_dns_cache[cache_key] = return_path_spf_txt_verified
    if return_path_spf_txt_verified:
        mismatch = [
            item for item in mismatch
            if item.get("field") != "Return-Path"
        ]
    header_alignment = _header_alignment(primary)
    if return_path_spf_txt_verified:
        header_alignment["domain_mismatches"] = mismatch
        if not mismatch and not header_alignment.get(
            "suspicious_display_name_domain_discrepancy"
        ):
            header_alignment["status"] = "aligned"
    spf_auth_results = [item["result"] for item in auth["spf"]]
    live_spf_status = spf.get("status", "not_evaluated")
    comparable_spf_statuses = {"pass", "fail", "softfail", "neutral", "permerror"}
    if not spf_auth_results:
        spf_alignment_status = "no_authentication_results"
    elif live_spf_status not in comparable_spf_statuses:
        spf_alignment_status = "not_comparable"
    elif any(result in comparable_spf_statuses for result in spf_auth_results):
        spf_alignment_status = (
            "consistent" if live_spf_status in spf_auth_results else "conflict"
        )
    else:
        spf_alignment_status = "not_comparable"
    authentication_alignment = {
        "authentication_results": auth,
        "live_dns_spf_status": live_spf_status,
        "live_spf_comparison": spf_alignment_status,
        "spf_scope": spf.get("scope"),
    }
    return {
        "messages": records,
        "received_chain": [hop for record in records for hop in record.get("received", [])],
        "received_ip_sources": received_ip_sources,
        "received_host_sources": received_host_sources,
        "authentication_results": auth,
        "authentication_result_headers": auth_values,
        "sender_domain_for_spf": sender_domain,
        "from_domain": header_alignment["from_domain"],
        "spf_dns_evaluation": spf,
        "header_domain_mismatches": mismatch,
        "return_path_spf_txt_verified": return_path_spf_txt_verified,
        "header_alignment": header_alignment,
        "authentication_alignment": authentication_alignment,
    }


def _header_values_from_node(node: dict[str, Any], name: str) -> list[str]:
    return list(next(
        (items for key, items in node.get("headers", {}).items() if key.casefold() == name.casefold()),
        [],
    ))


def _socket_dns_fallback(name: str, record_type: str) -> list[str]:
    family = socket.AF_INET if record_type.upper() == "A" else socket.AF_INET6
    for attempt in range(MAX_NETWORK_ATTEMPTS):
        try:
            return list(dict.fromkeys(
                item[4][0] for item in socket.getaddrinfo(name, None, family, socket.SOCK_STREAM)
            ))
        except OSError:
            if attempt + 1 < MAX_NETWORK_ATTEMPTS:
                time.sleep(_retry_delay(attempt))
    return []


def _txt_record_text(answer: Any) -> str:
    """Join a dnspython TXT RDATA's byte chunks without iterating bytes as integers."""
    strings = getattr(answer, "strings", None)
    if strings is None:
        return str(answer).strip('"')
    if isinstance(strings, str):
        return strings
    if isinstance(strings, (bytes, bytearray, memoryview, int)):
        components = (strings,)
    else:
        components = strings
    chunks = []
    for component in components:
        if isinstance(component, bytes):
            chunks.append(component)
        elif isinstance(component, (bytearray, memoryview)):
            chunks.append(bytes(component))
        elif isinstance(component, str):
            chunks.append(component.encode("utf-8"))
        elif isinstance(component, int):
            chunks.append(bytes((component,)))
        else:
            raise TypeError(f"Unsupported dnspython TXT chunk type: {type(component).__name__}")
    return b"".join(chunks).decode("utf-8", errors="replace")


def _dns_answer_records(answers: Any, record_type: str) -> list[str]:
    kind = record_type.upper()
    if kind == "TXT":
        return [_txt_record_text(answer) for answer in answers]
    if kind == "MX":
        return [
            f"{answer.preference} {str(answer.exchange).rstrip('.') or '.'}"
            for answer in answers
        ]
    return [str(answer).rstrip(".") for answer in answers]


def _public_dns_fallback(
    name: str, record_type: str, timeout: float, system_attempts: int
) -> tuple[list[str], dict[str, Any]]:
    """Retry failed system-resolver queries through explicit public recursive resolvers."""
    global _LAST_WORKING_PUBLIC_DNS_NAMESERVER
    try:
        import dns.resolver  # type: ignore[import-not-found]
    except ImportError:
        return [], {
            "status": "unavailable", "resolver": "public_dns_fallback",
            "system_attempts": system_attempts, "error": "module_not_installed",
        }

    absolute_name = name.rstrip(".") + "."
    fallback_timeout = min(max(timeout, 0.1), RDAP_DNS_FALLBACK_TIMEOUT)
    errors = []
    attempted_nameservers = []
    fallback_attempt_limit = min(MAX_PUBLIC_DNS_ATTEMPTS, len(PUBLIC_DNS_NAMESERVERS))
    with _PUBLIC_DNS_LOCK:
        preferred_nameserver = _LAST_WORKING_PUBLIC_DNS_NAMESERVER
    nameservers = list(PUBLIC_DNS_NAMESERVERS)
    if preferred_nameserver in nameservers:
        preferred_index = nameservers.index(preferred_nameserver)
        nameservers = nameservers[preferred_index:] + nameservers[:preferred_index]
    for nameserver in nameservers[:fallback_attempt_limit]:
        attempted_nameservers.append(nameserver)
        try:
            resolver = dns.resolver.Resolver(configure=False)
            resolver.nameservers = [nameserver]
            resolver.timeout = fallback_timeout
            resolver.lifetime = fallback_timeout
            answers = resolver.resolve(absolute_name, record_type, lifetime=fallback_timeout)
            records = _dns_answer_records(answers, record_type)
            with _PUBLIC_DNS_LOCK:
                _LAST_WORKING_PUBLIC_DNS_NAMESERVER = nameserver
            return records, {
                "status": "fallback_records_found" if records else "no_records",
                "resolver": "public_dns_fallback",
                "nameservers": attempted_nameservers,
                "successful_nameserver": nameserver,
                "system_attempts": system_attempts,
                "fallback_attempts": len(attempted_nameservers),
            }
        except Exception as exc:
            if exc.__class__.__name__ == "NXDOMAIN":
                with _PUBLIC_DNS_LOCK:
                    _LAST_WORKING_PUBLIC_DNS_NAMESERVER = nameserver
                return [], {
                    "status": "nxdomain", "resolver": "public_dns_fallback",
                    "nameservers": attempted_nameservers,
                    "successful_nameserver": nameserver,
                    "system_attempts": system_attempts,
                    "fallback_attempts": len(attempted_nameservers),
                }
            if exc.__class__.__name__ == "NoAnswer":
                with _PUBLIC_DNS_LOCK:
                    _LAST_WORKING_PUBLIC_DNS_NAMESERVER = nameserver
                return [], {
                    "status": "no_records", "resolver": "public_dns_fallback",
                    "nameservers": attempted_nameservers,
                    "successful_nameserver": nameserver,
                    "system_attempts": system_attempts,
                    "fallback_attempts": len(attempted_nameservers),
                }
            errors.append(f"{nameserver}: {exc}")
    return [], {
        "status": "lookup_failed",
        "resolver": "public_dns_fallback",
        "nameservers": attempted_nameservers,
        "system_attempts": system_attempts,
        "fallback_attempts": len(attempted_nameservers),
        "error": "; ".join(errors),
    }


def _dns_records_with_status(
    name: str, record_type: str, timeout: float = NETWORK_TIMEOUT
) -> tuple[list[str], dict[str, Any]]:
    """Query the system resolver, then public DNS and socket fallbacks when appropriate."""
    try:
        import dns.resolver  # type: ignore[import-not-found]
    except ImportError:
        if record_type.upper() in ("A", "AAAA"):
            records = _socket_dns_fallback(name, record_type)
            return records, {
                "status": "records_found" if records else "no_records_or_lookup_error",
                "resolver": "socket_fallback",
            }
        return [], {"status": "unavailable", "resolver": "dnspython", "error": "module_not_installed"}

    last_error: Exception | None = None
    system_attempt_limit = max(1, MAX_NETWORK_ATTEMPTS - 1)
    system_timeout = min(max(timeout, 0.1), 0.75)
    for attempt in range(system_attempt_limit):
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = system_timeout
            resolver.lifetime = system_timeout
            answers = resolver.resolve(name, record_type, lifetime=system_timeout)
            records = _dns_answer_records(answers, record_type)
            return records, {
                "status": "records_found" if records else "no_records",
                "resolver": "dnspython",
                "attempts": attempt + 1,
            }
        except Exception as exc:
            last_error = exc
            if exc.__class__.__name__ == "NXDOMAIN":
                return [], {"status": "nxdomain", "resolver": "dnspython", "attempts": attempt + 1}
            if exc.__class__.__name__ == "NoAnswer":
                return [], {"status": "no_records", "resolver": "dnspython", "attempts": attempt + 1}
            if attempt + 1 < system_attempt_limit:
                time.sleep(0.25 * (attempt + 1))

    fallback_records, fallback_status = _public_dns_fallback(
        name, record_type, timeout, system_attempt_limit
    )
    if fallback_status["status"] != "lookup_failed":
        return fallback_records, fallback_status
    fallback_status["system_error"] = str(last_error) if last_error else None
    return fallback_records, fallback_status


def _cached_dns_records(
    name: str, record_type: str,
    cache: dict[tuple[str, str], Any] | None = None,
    timeout: float = NETWORK_TIMEOUT,
) -> tuple[list[str], dict[str, Any]]:
    key = (name.casefold().rstrip("."), record_type.upper())
    if cache is not None and key in cache:
        records, status = cache[key]
        return list(records), copy.deepcopy(status)
    records, status = _dns_records_with_status(name, record_type, timeout)
    if cache is not None:
        cache[key] = (list(records), copy.deepcopy(status))
    return records, status


def _retry_delay(attempt: int, retry_after: str | None = None) -> float:
    if retry_after:
        try:
            try:
                requested_delay = float(retry_after)
            except ValueError:
                retry_time = parsedate_to_datetime(retry_after)
                if retry_time.tzinfo is None:
                    retry_time = retry_time.replace(tzinfo=timezone.utc)
                requested_delay = (
                    retry_time.astimezone(timezone.utc) - datetime.now(timezone.utc)
                ).total_seconds()
            if math.isfinite(requested_delay):
                return min(max(requested_delay, 0.0), 5.0)
        except (TypeError, ValueError, OverflowError):
            pass
    base_delay = min(0.5 * (2 ** max(attempt, 0)), 2.0)
    jitter = random.uniform(0.0, min(0.25, base_delay * 0.2))
    return min(base_delay + jitter, 2.0)


def _pace_batch_api(batch_state: dict[str, Any] | None, interval: float = 0.25) -> None:
    if batch_state is None:
        return
    last_request = batch_state.get("last_request_at", 0.0)
    if isinstance(last_request, (int, float)):
        remaining = interval - (time.monotonic() - float(last_request))
        if remaining > 0:
            time.sleep(remaining)
    batch_state["last_request_at"] = time.monotonic()


def extract_urls(text_blobs: list[str]) -> list[str]:
    """Extract unique HTTP(S) URLs and trim punctuation outside the URL."""
    urls: list[str] = []
    for blob in text_blobs:
        for candidate in URL_RE.findall(blob):
            cleaned = candidate.rstrip(".,;:!?)]}")
            if cleaned and cleaned not in urls:
                urls.append(cleaned)
    return urls


def _unicode_script(character: str) -> str:
    if not character.isalpha():
        return "COMMON"
    name = unicodedata.name(character, "")
    for script in ("LATIN", "CYRILLIC", "GREEK", "HEBREW", "ARABIC", "ARMENIAN",
                   "GEORGIAN", "HIRAGANA", "KATAKANA", "HANGUL", "CJK", "DEVANAGARI"):
        if script in name:
            return script
    return "OTHER"


def _decode_idna_host(host: str) -> tuple[str, str, list[str]]:
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        ascii_host = host.lower()
    decoded_labels: list[str] = []
    for label in ascii_host.split("."):
        try:
            decoded_labels.append(label.encode("ascii").decode("idna"))
        except (UnicodeError, UnicodeDecodeError):
            decoded_labels.append(label)
    return ascii_host, ".".join(decoded_labels), decoded_labels


def inspect_url(url: str) -> dict[str, Any]:
    """Inspect URL host, IDN/confusable and structural signals without altering the source URL."""
    findings: list[dict[str, Any]] = []

    def flag(code: str, detail: Any = None) -> None:
        findings.append({"code": code, "detail": detail})

    result: dict[str, Any] = {
        "url": url, "hostname": None, "ascii_hostname": None, "unicode_hostname": None,
        "punycode_labels": [], "mixed_script_labels": [], "confusable_characters": [],
        "leet_normalizations": [], "brand_lookalikes": [], "ip_literal": None,
        "userinfo_present": False, "port": None, "non_standard_port": False,
        "deep_subdomain": False, "redirect_parameters": [], "redirect_targets": [],
        "suspicious_path_extension": None, "suspicious_query_indicators": [],
        "context_terms": [], "findings": findings,
    }
    try:
        parsed = urlparse(html_lib.unescape(url))
        host = (parsed.hostname or "").rstrip(".")
        if not host:
            flag("invalid_url", "URL has no hostname")
            return result
        ascii_host, unicode_host, decoded_labels = _decode_idna_host(host)
        result.update({
            "hostname": host, "ascii_hostname": ascii_host, "unicode_hostname": unicode_host,
        })
        root_domain = _organizational_domain(ascii_host) or ascii_host
        root_parts = root_domain.split(".")
        root_suffix = ".".join(root_parts[1:])
        brand_lookalikes = []
        for brand in PROTECTED_BRANDS:
            brand_pattern = r"[-.\s]*".join(
                re.escape(word) for word in brand.split()
            )
            if not re.search(
                rf"(?<![a-z0-9]){brand_pattern}(?![a-z0-9])", ascii_host
            ):
                continue
            compact_brand = re.sub(r"[^a-z0-9]", "", brand)
            canonical_brand_root = (
                re.sub(r"[^a-z0-9]", "", root_parts[0]) == compact_brand
                and root_suffix in PROTECTED_BRAND_TLDS
            )
            if canonical_brand_root:
                continue
            brand_lookalikes.append({
                "brand": brand,
                "hostname": ascii_host,
                "registrable_domain": root_domain,
            })
        if brand_lookalikes:
            result["brand_lookalikes"] = brand_lookalikes
            flag("identity_lookalike_host", brand_lookalikes)
        punycode_labels = [label for label in ascii_host.split(".") if label.startswith("xn--")]
        result["punycode_labels"] = punycode_labels
        if punycode_labels:
            flag("punycode_domain", punycode_labels)

        mixed_labels = []
        for label in decoded_labels:
            scripts = sorted({script for script in map(_unicode_script, label) if script not in ("COMMON", "OTHER")})
            if len(scripts) > 1:
                mixed_labels.append({"label": label, "scripts": scripts})
        result["mixed_script_labels"] = mixed_labels
        if mixed_labels:
            flag("mixed_script_hostname", mixed_labels)

        mixed_label_names = {item["label"] for item in mixed_labels}
        confusables = [
            {"character": character, "replacement": CONFUSABLES[character.casefold()]}
            for label in decoded_labels if label in mixed_label_names
            for character in label
            if character.casefold() in CONFUSABLES
        ]
        result["confusable_characters"] = confusables
        if confusables:
            flag("confusable_characters", confusables)

        try:
            address = ipaddress.ip_address(host)
            result["ip_literal"] = {"ip": str(address), "scope": _ip_scope(str(address))}
            flag("ip_literal_url", result["ip_literal"])
        except ValueError:
            pass
        authority = parsed.netloc.rsplit("@", 1)
        result["userinfo_present"] = len(authority) == 2
        if result["userinfo_present"]:
            flag("userinfo_host_trick", "URL authority contains userinfo before @")
        try:
            port = parsed.port
        except ValueError as exc:
            port = None
            flag("invalid_port", str(exc))
        result["port"] = port
        expected_port = 80 if parsed.scheme.lower() == "http" else 443
        if port is not None and port != expected_port:
            result["non_standard_port"] = True
            flag("non_standard_port", port)
        labels = ascii_host.split(".")
        result["deep_subdomain"] = len(labels) >= 6
        if result["deep_subdomain"]:
            flag("deep_subdomain", {"label_count": len(labels)})

        query_pairs = parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=200)
        redirect_names = {"url", "redirect", "redirect_url", "return", "returnurl", "next",
                          "continue", "target", "dest", "destination", "redir", "callback", "goto"}
        redirects = [{"parameter": key, "value": value[:500]} for key, value in query_pairs
                     if key.casefold() in redirect_names]
        result["redirect_parameters"] = [entry["parameter"] for entry in redirects]
        result["redirect_targets"] = redirects
        if redirects:
            external_redirect_targets: list[dict[str, str]] = []
            for redirect in redirects:
                target = redirect["value"].strip()
                if not target:
                    continue
                try:
                    target_parsed = urlparse(target)
                    target_host = (
                        target_parsed.hostname or ""
                    ).strip().rstrip(".").casefold()
                except (ValueError, UnicodeError):
                    target_host = ""
                if not target_host:
                    continue
                if not _organizationally_aligned(ascii_host, target_host):
                    external_redirect_targets.append(redirect)
            if external_redirect_targets:
                flag(
                    "redirect_query_parameter",
                    [entry["parameter"] for entry in external_redirect_targets],
                )
        query_anomalies = []
        if len(parsed.query) > 500:
            query_anomalies.append("unusually_long_query")
        if re.search(r"%(?:25|2f|3a|40|3d|26)", parsed.query, re.IGNORECASE):
            query_anomalies.append("encoded_delimiter")
        if any(re.search(r"(?i)(?:powershell|javascript:|data:application|\.exe(?:$|[?&#]))", value)
               for _, value in query_pairs):
            query_anomalies.append("script_or_executable_query_value")
        if any(re.fullmatch(r"[A-Za-z0-9_=-]{64,}", value) for _, value in query_pairs):
            query_anomalies.append("opaque_encoded_query_value")
        result["suspicious_query_indicators"] = query_anomalies
        if query_anomalies:
            flag("suspicious_query_pattern", query_anomalies)
        extension = Path(parsed.path).suffix.casefold()
        if extension in {".exe", ".scr", ".js", ".hta", ".msi", ".iso", ".lnk", ".ps1", ".zip"}:
            result["suspicious_path_extension"] = extension
            flag("downloadable_file_extension", extension)
    except (ValueError, UnicodeError) as exc:
        flag("url_parse_error", str(exc))
    return result


def _url_is_embedded_asset(url: str, html_bodies: list[str]) -> bool:
    occurrences = [
        (body, match.start())
        for body in html_bodies
        for match in re.finditer(re.escape(url), body, re.IGNORECASE)
    ]
    if not occurrences:
        return False
    for body, position in occurrences:
        tag_start = body.rfind("<", 0, position)
        tag_end = body.find(">", position)
        tag = body[tag_start:tag_end + 1] if tag_start >= 0 and tag_end >= 0 else ""
        is_asset_tag = bool(re.match(r"(?is)<\s*(?:img|source|script|link)\b", tag))
        css_start = body.rfind("url(", 0, position)
        css_end = body.find(")", position)
        is_css_asset = css_start >= 0 and css_end >= position
        if not is_asset_tag and not is_css_asset:
            return False
    return True


def _spf_lookup_count(state: dict[str, Any]) -> bool:
    state["lookups"] += 1
    return state["lookups"] <= 10


def _evaluate_spf_domain(domain: str, ip: ipaddress._BaseAddress, state: dict[str, Any],
                         depth: int = 0, chain: tuple[str, ...] = (),
                         initial_records: list[str] | None = None,
                         dns_cache: dict[tuple[str, str], Any] | None = None) -> str:
    if depth > 8 or domain in chain or not _spf_lookup_count(state):
        return "inconclusive"
    txt_records = initial_records if initial_records is not None else _cached_dns_records(
        domain, "TXT", dns_cache
    )[0]
    records = [r for r in txt_records if r.lower().startswith("v=spf1")]
    state["records"].append({"domain": domain, "records": records})
    if not records:
        return "inconclusive" if depth > 0 else "none"
    if len(records) != 1:
        return "inconclusive"
    terms = records[0].split()[1:]
    redirect_domain = None
    for term in terms:
        if term.lower().startswith("redirect="):
            redirect_value = term.split("=", 1)[1]
            if "%" in redirect_value:
                state["unsupported_bypassed"] = True
            else:
                redirect_domain = redirect_value
            continue
        qualifier = "+"
        if term[:1] in "+-~?":
            qualifier, term = term[0], term[1:]
        name, _, value = term.partition(":")
        name = name.lower()
        if name in ("exists", "ptr", "exp") or "%" in term:
            state["unsupported_bypassed"] = True
            continue
        if name == "all":
            if state.get("unsupported_bypassed"):
                return "inconclusive"
            return {"-": "fail", "~": "softfail", "?": "neutral", "+": "pass"}[qualifier]
        matched = False
        if name in ("ip4", "ip6"):
            try:
                matched = ip in ipaddress.ip_network(value, strict=False)
            except ValueError:
                return "inconclusive"
        elif name == "include":
            if not value:
                return "inconclusive"
            result = _evaluate_spf_domain(
                value, ip, state, depth + 1, chain + (domain,),
                dns_cache=dns_cache,
            )
            matched = result == "pass"
            if result == "inconclusive":
                state["unsupported_bypassed"] = True
            if result in ("none", "inconclusive", "permerror", "temperror"):
                return "inconclusive"
        elif name == "a":
            target, _, prefix = value.partition("/")
            target = target or domain
            if not _spf_lookup_count(state):
                return "inconclusive"
            rec_type = "AAAA" if ip.version == 6 else "A"
            target_records, target_status = _cached_dns_records(target, rec_type, dns_cache)
            if target_status.get("status") in (
                "lookup_failed", "temperror", "unavailable",
            ):
                return "inconclusive"
            for addr in target_records:
                try:
                    network = ipaddress.ip_network(f"{addr}/{prefix or ip.max_prefixlen}", strict=False)
                    if ip in network:
                        matched = True
                        break
                except ValueError:
                    continue
        elif name == "mx":
            target, _, prefix = value.partition("/")
            target = target or domain
            if not _spf_lookup_count(state):
                return "inconclusive"
            mx_records, mx_status = _cached_dns_records(target, "MX", dns_cache)
            if mx_status.get("status") in (
                "lookup_failed", "temperror", "unavailable",
            ):
                return "inconclusive"
            mx_hosts = [
                record.split(maxsplit=1)[-1]
                for record in mx_records
            ]
            for host in mx_hosts[:10]:
                host_records, host_status = _cached_dns_records(
                    host, "AAAA" if ip.version == 6 else "A", dns_cache
                )
                if host_status.get("status") in (
                    "lookup_failed", "temperror", "unavailable",
                ):
                    return "inconclusive"
                for addr in host_records:
                    try:
                        network = ipaddress.ip_network(f"{addr}/{prefix or ip.max_prefixlen}", strict=False)
                        if ip in network:
                            matched = True
                            break
                    except ValueError:
                        continue
                if matched:
                    break
        if matched:
            return {"-": "fail", "~": "softfail", "?": "neutral", "+": "pass"}[qualifier]
    if redirect_domain:
        redirect_result = _evaluate_spf_domain(
            redirect_domain, ip, state, depth + 1, chain + (domain,),
            dns_cache=dns_cache,
        )
        if redirect_result in ("none", "permerror", "temperror"):
            return "inconclusive"
        return redirect_result
    if state.get("unsupported_bypassed"):
        return "inconclusive"
    return "neutral"


def evaluate_spf(
    domain: str, sending_ips: list[str],
    dns_cache: dict[tuple[str, str], Any] | None = None,
) -> dict[str, Any]:
    """Evaluate a bounded subset of SPF mechanisms against public Received source IPs."""
    output = {
        "domain": domain,
        "status": "not_evaluated",
        "records": [],
        "evaluations": [],
        "scope": {
            "sending_ip_source": "Public IPs from Received 'from' clauses, including resolved hostnames",
            "supported_mechanisms": ["ip4", "ip6", "a", "mx", "include", "redirect", "all"],
            "unsupported_mechanisms": ["macro expansion", "ptr", "exists", "exp"],
            "lookup_limit": 10,
            "recursion_limit": 8,
            "note": "This is a bounded diagnostic evaluation, not a complete RFC SPF implementation.",
        },
    }
    if not _module_available("dns"):
        output.update({
            "status": "unavailable",
            "note": "dnspython is required for SPF TXT evaluation; install it to enable live SPF checks.",
            "dns_query_status": {"status": "unavailable", "resolver": "dnspython"},
        })
        return output
    txt_values, dns_status = _cached_dns_records(domain, "TXT", dns_cache)
    root_records = [record for record in txt_values if record.lower().startswith("v=spf1")]
    output["dns_query_status"] = dns_status
    if not sending_ips:
        output["records"].append({"domain": domain, "records": root_records})
        output["status"] = (
            "not_evaluated" if root_records else
            "temperror" if dns_status["status"] in ("lookup_failed", "unavailable") else "none"
        )
        output["note"] = (
            "SPF TXT records were queried, but no public sending IP was available for evaluation."
            if dns_status["status"] in ("records_found", "fallback_records_found", "no_records", "nxdomain")
            else "SPF evaluation could not proceed because the TXT lookup failed."
        )
        return output
    for value in sending_ips:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            continue
        state: dict[str, Any] = {"lookups": 0, "records": []}
        result = _evaluate_spf_domain(
            domain, ip, state, initial_records=root_records, dns_cache=dns_cache
        )
        output["records"].extend(state["records"])
        output["evaluations"].append({
            "ip": value, "result": result, "dns_lookups": state["lookups"],
        })
    statuses = [item["result"] for item in output["evaluations"]]
    if "pass" in statuses:
        output["status"] = "pass"
    elif "fail" in statuses:
        output["status"] = "fail"
    elif "softfail" in statuses:
        output["status"] = "softfail"
    elif "inconclusive" in statuses:
        output["status"] = "inconclusive"
    elif "permerror" in statuses:
        output["status"] = "inconclusive"
    else:
        output["status"] = statuses[0] if statuses else "not_evaluated"
    if not root_records and dns_status["status"] in ("lookup_failed", "unavailable"):
        output["status"] = "temperror"
    elif not root_records and dns_status["status"] in (
        "records_found", "fallback_records_found", "no_records", "nxdomain",
    ):
        output["status"] = "inconclusive"
    output["note"] = "Results apply only to the listed public Received source IPs and supported SPF mechanisms."
    return output


def extract_and_enrich_iocs(parsed: dict[str, Any], headers: dict[str, Any],
                            network_timeout: float = NETWORK_TIMEOUT, max_domains: int = 30,
                            max_ips: int = 30,
                            batch_cache: dict[str, Any] | None = None) -> dict[str, Any]:
    """Extract unique URLs/domains/IPs and perform bounded DNS plus RDAP enrichment."""
    blobs = _collect_header_and_body_text(parsed["tree"])
    urls = extract_urls(blobs)
    LOG.info("URL INSPECTION STARTED (%d URL(s))", len(urls))
    inspection_cache = (
        batch_cache.setdefault("url_inspections", {}) if batch_cache is not None else {}
    )
    html_bodies = [
        body for node in _flatten_messages(parsed["tree"])
        for body in node.get("html_bodies", [])
    ]
    display_tokens = _identity_tokens(
        headers.get("header_alignment", {}).get("display_name", "") or ""
    )
    url_inspections = []
    for url in urls:
        cache_key = _normalized_vt_url_key(url)
        cached_inspection = inspection_cache.get(cache_key)
        if isinstance(cached_inspection, dict):
            inspection = copy.deepcopy(cached_inspection)
            inspection["url"] = url
        else:
            inspection = inspect_url(url)
            inspection_cache[cache_key] = copy.deepcopy(inspection)
        inspection["content_context"] = {
            "embedded_asset": _url_is_embedded_asset(url, html_bodies),
        }
        url_inspections.append(inspection)
    sender_domain = headers.get("from_domain")
    for inspection in url_inspections:
        host = inspection.get("ascii_hostname")
        if not host or inspection.get("ip_literal"):
            status = "ip_literal" if inspection.get("ip_literal") else "invalid_or_missing_host"
            matches_sender = False
        elif not sender_domain:
            status = "not_assessed"
            matches_sender = None
        else:
            matches_sender = _organizationally_aligned(host, sender_domain)
            status = "aligned" if matches_sender else "external"
        host_domain = _organizational_domain(host)
        host_tokens = _identity_tokens(host_domain or "")
        identity_lookalikes = [
            {"display_token": display_token, "host_token": host_token}
            for display_token in display_tokens
            for host_token in host_tokens
            if display_token != host_token
            and _identity_tokens_match(display_token, host_token)
            and not matches_sender
        ]
        if identity_lookalikes and not any(
            finding.get("code") == "identity_lookalike_host"
            for finding in inspection.get("findings", [])
        ):
            inspection["findings"].append({
                "code": "identity_lookalike_host",
                "detail": identity_lookalikes,
            })
        lookalike_codes = {
            "punycode_domain", "mixed_script_hostname", "confusable_characters",
            "identity_lookalike_host",
        }
        lookalike_findings = [
            finding for finding in inspection["findings"]
            if finding.get("code") in lookalike_codes
        ]
        inspection["sender_domain_alignment"] = {
            "expected_sender_domain": sender_domain,
            "url_host": host,
            "matches_sender_domain": matches_sender,
            "status": status,
            "lookalike_findings": lookalike_findings,
        }
    LOG.success("URL INSPECTION DONE (%d URL(s))", len(url_inspections))
    ips: list[dict[str, str]] = []
    for blob in blobs:
        for value in _extract_ips(blob):
            if not any(item["ip"] == value for item in ips):
                ips.append({"ip": value, "scope": _ip_scope(value) or "unknown"})
    domains: list[str] = []

    def add_domain(value: str | None) -> None:
        if not value:
            return
        domain = value.strip().casefold().rstrip(".")
        try:
            domain = domain.encode("idna").decode("ascii")
        except UnicodeError:
            pass
        if domain and domain not in domains:
            domains.append(domain)

    add_domain(headers.get("from_domain"))
    add_domain(headers.get("sender_domain_for_spf"))
    for inspection in url_inspections:
        host = inspection.get("ascii_hostname")
        if host and not inspection.get("ip_literal"):
            add_domain(host)
    for blob in blobs:
        for address in EMAIL_RE.findall(blob):
            domain = address.rsplit("@", 1)[-1].lower()
            try:
                domain = domain.encode("idna").decode("ascii")
            except UnicodeError:
                pass
            add_domain(domain)
    domains = domains[:max_domains]
    public_ips = [item["ip"] for item in ips if item["scope"] == "public"][:max_ips]
    LOG.info("Extracted %d URL(s), %d domain(s), and %d IP address(es)", len(urls), len(domains), len(ips))
    LOG.info("DNS/RDAP ENRICHMENT STARTED (%d domain(s), %d public IP(s))",
             len(domains), len(public_ips))
    domain_info: list[dict[str, Any]] = []
    ip_info: list[dict[str, Any]] = []
    domain_cache = batch_cache.setdefault("domains", {}) if batch_cache is not None else {}
    ip_cache = batch_cache.setdefault("ips", {}) if batch_cache is not None else {}
    dns_record_cache = (
        batch_cache.setdefault("dns_records", {}) if batch_cache is not None else None
    )
    uncached_domains = [domain for domain in domains if domain not in domain_cache]
    uncached_public_ips = [ip for ip in public_ips if ip not in ip_cache]
    dns_kinds = ("A", "AAAA", "MX", "TXT")
    task_count = len(uncached_domains) * (len(dns_kinds) + 1) + len(uncached_public_ips)
    rdap_elapsed_seconds = 0.0
    if task_count:
        with ThreadPoolExecutor(
            max_workers=min(MAX_ENRICHMENT_WORKERS, task_count),
            thread_name_prefix="phish-enrichment",
        ) as executor:
            domain_dns_futures = [
                {
                    kind: executor.submit(
                        _cached_dns_records, domain, kind,
                        dns_record_cache, network_timeout,
                    )
                    for kind in dns_kinds
                }
                for domain in uncached_domains
            ]
            rdap_started = time.perf_counter()
            domain_rdap_futures = [
                executor.submit(
                    _http_json_with_status,
                    "https://rdap.org/domain/" + quote(domain, safe=".-"),
                    max(network_timeout, 1),
                )
                for domain in uncached_domains
            ]
            ip_rdap_futures = [
                executor.submit(
                    _http_json_with_status,
                    "https://rdap.org/ip/" + quote(ip, safe=":."),
                    max(network_timeout, 1),
                )
                for ip in uncached_public_ips
            ]
            rdap_futures = domain_rdap_futures + ip_rdap_futures
            if rdap_futures:
                wait(rdap_futures)
                rdap_elapsed_seconds = time.perf_counter() - rdap_started
            for domain, dns_futures, rdap_future in zip(
                uncached_domains, domain_dns_futures, domain_rdap_futures
            ):
                dns_results = {
                    kind: future.result() for kind, future in dns_futures.items()
                }
                domain_cache[domain] = _build_domain_enrichment(
                    domain,
                    {kind: result[0] for kind, result in dns_results.items()},
                    {kind: result[1] for kind, result in dns_results.items()},
                    *rdap_future.result(),
                )
            for ip, rdap_future in zip(uncached_public_ips, ip_rdap_futures):
                ip_cache[ip] = _build_ip_enrichment(ip, *rdap_future.result())
    domain_info = [copy.deepcopy(domain_cache[domain]) for domain in domains]
    ip_info = [copy.deepcopy(ip_cache[ip]) for ip in public_ips]
    _log_enrichment_status(domain_info, ip_info, rdap_elapsed_seconds)
    lure_analysis = _analyze_lure_social_engineering(parsed, headers)
    return {"urls": urls, "url_inspections": url_inspections, "domains": domains, "ips": ips,
            "domain_intelligence": domain_info, "public_ip_intelligence": ip_info,
            "lure_social_engineering": lure_analysis}


def _http_json_with_status(
    url: str, timeout: float = NETWORK_TIMEOUT, headers: dict[str, str] | None = None
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    timeout = min(max(timeout, 0.1), RDAP_HTTP_TIMEOUT)
    rdap_host = urlparse(url).hostname or ""
    with _RDAP_HOST_FAILURE_LOCK:
        cached_result = _RDAP_HTTP_RESULT_CACHE.get(url)
        if isinstance(cached_result, tuple) and len(cached_result) == 2:
            return copy.deepcopy(cached_result[0]), copy.deepcopy(cached_result[1])
    with _RDAP_HOST_FAILURE_LOCK:
        cached_failure = _RDAP_HOST_FAILURE_CACHE.get(rdap_host.casefold())
    if isinstance(cached_failure, dict):
        return None, copy.deepcopy(cached_failure)

    def cache_host_failure(status: dict[str, Any]) -> dict[str, Any]:
        if rdap_host:
            with _RDAP_HOST_FAILURE_LOCK:
                _RDAP_HOST_FAILURE_CACHE[rdap_host.casefold()] = copy.deepcopy(status)
        return copy.deepcopy(status)

    def read_response(response: Any, attempts: int) -> tuple[dict[str, Any] | None, dict[str, Any]]:
        with response:
            data = json.loads(response.read(2_000_000).decode("utf-8", errors="replace"))
            http_status = response.status
        if isinstance(data, dict):
            status = {"status": "available", "http_status": http_status, "attempts": attempts}
            with _RDAP_HOST_FAILURE_LOCK:
                _RDAP_HTTP_RESULT_CACHE[url] = (
                    copy.deepcopy(data), copy.deepcopy(status),
                )
            return data, status
        return None, {"status": "invalid_response", "http_status": http_status, "attempts": attempts}

    def is_name_resolution_error(exc: Exception) -> bool:
        reason = getattr(exc, "reason", None)
        if isinstance(exc, socket.gaierror) or isinstance(reason, socket.gaierror):
            return True
        error_text = f"{exc} {reason or ''}".casefold()
        return any(marker in error_text for marker in (
            "getaddrinfo failed",
            "name or service not known",
            "temporary failure in name resolution",
            "nodename nor servname provided",
            "no address associated with hostname",
            "name resolution failed",
            "host not found",
        ))

    def open_with_resolved_host(
        addresses: list[str], hostname: str
    ) -> tuple[Any | None, int, str | None]:
        if getproxies():
            return None, 0, "DNS fallback skipped because an HTTP proxy is configured"

        normalized_target = hostname.casefold().rstrip(".")

        def connection_factory(connection_class: Any, address: str) -> Any:
            def create_connection(connection_host: str, **connection_options: Any) -> Any:
                connection = connection_class(connection_host, **connection_options)
                system_create_connection = connection._create_connection

                def connect(
                    endpoint: tuple[Any, ...], connect_timeout: Any,
                    source_address: Any,
                ) -> Any:
                    same_host = connection.host.casefold().rstrip(".") == normalized_target
                    if connection._tunnel_host or not same_host:
                        target = endpoint
                    else:
                        target = (address, endpoint[1])
                    return system_create_connection(target, connect_timeout, source_address)

                connection._create_connection = connect
                return connection
            return create_connection

        class ResolvedHTTPHandler(HTTPHandler):
            def http_open(self, request: Any) -> Any:
                return self.do_open(
                    connection_factory(http.client.HTTPConnection, address), request
                )

        class ResolvedHTTPSHandler(HTTPSHandler):
            def https_open(self, request: Any) -> Any:
                return self.do_open(
                    connection_factory(http.client.HTTPSConnection, address),
                    request,
                    context=self._context,
                )

        failures = []
        attempts = 0
        for address in addresses[:RDAP_MAX_FALLBACK_IPS]:
            attempts += 1
            opener = build_opener(
                ResolvedHTTPHandler(), ResolvedHTTPSHandler(), _RDAPRedirectHandler()
            )
            request = Request(url, headers={
                "User-Agent": "phish-triage/1.0", **(headers or {}),
            })
            try:
                fallback_timeout = min(timeout, RDAP_IP_FALLBACK_TIMEOUT)
                return opener.open(request, timeout=fallback_timeout), attempts, None
            except HTTPError as exc:
                return exc, attempts, None
            except (URLError, TimeoutError, OSError) as exc:
                failures.append(f"{address}: {exc}")
        return None, attempts, "; ".join(failures) or "No usable DNS addresses"

    rdap_attempt_limit = HTTP_ENRICHMENT_MAX_ATTEMPTS + RDAP_MAX_RATE_LIMIT_RETRIES
    for attempt in range(rdap_attempt_limit):
        try:
            request = Request(url, headers={"User-Agent": "phish-triage/1.0", **(headers or {})})
            opener = build_opener(_RDAPRedirectHandler())
            with opener.open(request, timeout=timeout) as response:
                data = json.loads(response.read(2_000_000).decode("utf-8", errors="replace"))
                if isinstance(data, dict):
                    status = {"status": "available", "http_status": response.status,
                              "attempts": attempt + 1}
                    with _RDAP_HOST_FAILURE_LOCK:
                        _RDAP_HTTP_RESULT_CACHE[url] = (
                            copy.deepcopy(data), copy.deepcopy(status),
                        )
                    return data, status
                return None, {"status": "invalid_response", "http_status": response.status,
                              "attempts": attempt + 1}
        except HTTPError as exc:
            if exc.code == 429:
                status = {
                    "status": "http_error",
                    "http_status": exc.code,
                    "attempts": attempt + 1,
                }
                with _RDAP_HOST_FAILURE_LOCK:
                    _RDAP_HTTP_RESULT_CACHE[url] = (None, copy.deepcopy(status))
                if attempt + 1 < rdap_attempt_limit:
                    delay = min(
                        _retry_delay(
                            attempt,
                            exc.headers.get("Retry-After") if exc.headers else None,
                        ),
                        RDAP_MAX_RETRY_DELAY,
                    )
                    exc.close()
                    time.sleep(delay)
                    continue
                return None, status
            if exc.code >= 500 and attempt + 1 < HTTP_ENRICHMENT_MAX_ATTEMPTS:
                delay = min(
                    _retry_delay(attempt, exc.headers.get("Retry-After") if exc.headers else None),
                    RDAP_MAX_RETRY_DELAY,
                )
                time.sleep(delay)
                continue
            status = {
                "status": "not_found" if exc.code in (404, 410) else "http_error",
                "http_status": exc.code,
                "attempts": attempt + 1,
            }
            if exc.code in (404, 410):
                with _RDAP_HOST_FAILURE_LOCK:
                    _RDAP_HTTP_RESULT_CACHE[url] = (None, copy.deepcopy(status))
            return None, status
        except (URLError, TimeoutError, OSError) as exc:
            if attempt + 1 < HTTP_ENRICHMENT_MAX_ATTEMPTS:
                delay = _retry_delay(attempt)
                time.sleep(delay)
                continue
            if is_name_resolution_error(exc) or isinstance(
                exc, (TimeoutError, URLError, OSError)
            ):
                hostname = urlparse(url).hostname
                if hostname:
                    dns_results = []
                    addresses = []
                    if getproxies():
                        fallback_detail = "DNS fallback skipped because an HTTP proxy is configured"
                    else:
                        dns_timeout = RDAP_DNS_FALLBACK_TIMEOUT
                        with ThreadPoolExecutor(
                            max_workers=2, thread_name_prefix="rdap-dns-fallback"
                        ) as dns_executor:
                            dns_futures = {
                                record_type: dns_executor.submit(
                                    _dns_records_with_status,
                                    hostname, record_type, dns_timeout,
                                )
                                for record_type in ("A", "AAAA")
                            }
                            dns_lookups: dict[str, tuple[list[str], dict[str, Any]]] = {}
                        for record_type in ("A", "AAAA"):
                            future = dns_futures[record_type]
                            try:
                                dns_lookups[record_type] = future.result()
                            except (OSError, TimeoutError, ValueError) as dns_error:
                                dns_lookups[record_type] = (
                                    [],
                                    {"status": "lookup_failed", "error": str(dns_error)},
                                )
                        for record_type in ("A", "AAAA"):
                            records, dns_status = dns_lookups[record_type]
                            dns_results.append(
                                f"{record_type}={dns_status.get('status', 'unknown')}"
                            )
                            for record in records:
                                try:
                                    normalized_address = str(ipaddress.ip_address(record))
                                except ValueError:
                                    continue
                                if normalized_address not in addresses:
                                    addresses.append(normalized_address)
                    addresses.sort(key=lambda address: ipaddress.ip_address(address).version)
                    if addresses:
                        fallback_response, fallback_attempts, fallback_error = (
                            open_with_resolved_host(addresses, hostname)
                        )
                        total_attempts = attempt + 1 + fallback_attempts
                        if isinstance(fallback_response, HTTPError):
                            if fallback_response.code == 429:
                                status = {
                                    "status": "http_error",
                                    "http_status": 429,
                                    "attempts": total_attempts,
                                }
                                with _RDAP_HOST_FAILURE_LOCK:
                                    _RDAP_HTTP_RESULT_CACHE[url] = (
                                        None, copy.deepcopy(status),
                                    )
                                if attempt + 1 < rdap_attempt_limit:
                                    delay = min(
                                        _retry_delay(
                                            attempt,
                                            fallback_response.headers.get("Retry-After")
                                            if fallback_response.headers else None,
                                        ),
                                        RDAP_MAX_RETRY_DELAY,
                                    )
                                    fallback_response.close()
                                    time.sleep(delay)
                                    continue
                                fallback_response.close()
                                return None, status
                            status_code = fallback_response.code
                            fallback_response.close()
                            return None, {
                                "status": "not_found" if status_code in (404, 410) else "http_error",
                                "http_status": status_code,
                                "attempts": total_attempts,
                            }
                        if fallback_response is not None:
                            try:
                                return read_response(fallback_response, total_attempts)
                            except json.JSONDecodeError as fallback_json_error:
                                return None, {
                                    "status": "invalid_json", "attempts": total_attempts,
                                    "error": str(fallback_json_error),
                                }
                            except (URLError, TimeoutError, OSError) as fallback_read_error:
                                return None, cache_host_failure({
                                    "status": "network_error", "attempts": total_attempts,
                                    "error": f"{exc}; DNS fallback response read failed: {fallback_read_error}",
                                })
                        fallback_detail = fallback_error or "resolved-address HTTP request failed"
                    elif not getproxies():
                        fallback_detail = "DNS fallback returned no A/AAAA addresses"
                    return None, cache_host_failure({
                        "status": "network_error",
                        "attempts": attempt + 1 + (
                            fallback_attempts if addresses else 0
                        ),
                        "error": (
                            f"{exc}; DNS fallback ({', '.join(dns_results)}): "
                            f"{fallback_detail}"
                        ),
                    })
            return None, cache_host_failure(
                {"status": "network_error", "attempts": attempt + 1, "error": str(exc)}
            )
        except json.JSONDecodeError as exc:
            return None, {"status": "invalid_json", "attempts": attempt + 1, "error": str(exc)}
    return None, cache_host_failure({
        "status": "retry_exhausted", "attempts": rdap_attempt_limit
    })


def _rdap_org(data: dict[str, Any]) -> str | None:
    entities = data.get("entities", [])
    for entity in entities if isinstance(entities, list) else []:
        if not isinstance(entity, dict):
            continue
        vcard = entity.get("vcardArray")
        properties = vcard[1] if isinstance(vcard, list) and len(vcard) > 1 else []
        for item in properties:
            if isinstance(item, list) and len(item) > 3 and item[0] in ("fn", "org") and item[3]:
                return str(item[3]) if isinstance(item[3], str) else ", ".join(map(str, item[3]))
        for role in entity.get("roles") or []:
            if role in ("registrar", "registrant", "administrative"):
                return entity.get("handle") or entity.get("name")
    return None


def _rdap_dates(data: dict[str, Any]) -> dict[str, str | None]:
    dates: dict[str, str | None] = {"created": None, "expires": None, "updated": None}
    event_map = {
        "registration": "created", "expiration": "expires", "last changed": "updated",
        "last update of rdap database": "updated",
    }
    events = data.get("events", [])
    for event in events if isinstance(events, list) else []:
        if not isinstance(event, dict):
            continue
        key = event_map.get(str(event.get("eventAction", "")).lower())
        if key and not dates[key]:
            dates[key] = event.get("eventDate")
    return dates


def _build_domain_enrichment(
    domain: str, dns_data: dict[str, list[str]], dns_status: dict[str, Any],
    rdap: dict[str, Any] | None, rdap_status: dict[str, Any],
) -> dict[str, Any]:
    registration = None
    if rdap:
        dates = _rdap_dates(rdap)
        age_days = None
        if dates["created"]:
            try:
                created = datetime.fromisoformat(dates["created"].replace("Z", "+00:00"))
                age_days = (datetime.now(timezone.utc) - created.astimezone(timezone.utc)).days
            except (TypeError, ValueError):
                pass
        registration = {
            "created": dates["created"],
            "expires": dates["expires"],
            "updated": dates["updated"],
            "age_days": age_days,
            "registrar_or_organization": _rdap_org(rdap),
            "name": rdap.get("ldhName"),
            "status": rdap.get("status", []),
            "source": "RDAP",
        }
    return {
        "domain": domain,
        "dns": dns_data,
        "registration": registration,
        "lookup_status": {"dns": dns_status, "rdap": rdap_status},
    }


def _build_ip_enrichment(
    ip: str, rdap: dict[str, Any] | None, rdap_status: dict[str, Any]
) -> dict[str, Any]:
    scope = _ip_scope(ip)
    network = None
    if rdap:
        dates = _rdap_dates(rdap)
        age_days = None
        if dates["created"]:
            try:
                created = datetime.fromisoformat(dates["created"].replace("Z", "+00:00"))
                age_days = (datetime.now(timezone.utc) - created.astimezone(timezone.utc)).days
            except (TypeError, ValueError):
                pass
        network = {
            "name": rdap.get("name"),
            "handle": rdap.get("handle"),
            "type": rdap.get("type"),
            "start_address": rdap.get("startAddress"),
            "end_address": rdap.get("endAddress"),
            "created": dates["created"],
            "updated": dates["updated"],
            "age_days": age_days,
            "organization": _rdap_org(rdap),
            "country": rdap.get("country"),
            "asn": rdap.get("asn"),
            "source": "RDAP",
        }
    return {"ip": ip, "scope": scope, "network": network, "lookup_status": {"rdap": rdap_status}}


def _log_enrichment_status(
    domain_info: list[dict[str, Any]], ip_info: list[dict[str, Any]],
    rdap_elapsed_seconds: float | None = None,
) -> None:
    dns_checks = [
        status
        for item in domain_info
        for status in item.get("lookup_status", {}).get("dns", {}).values()
    ]
    dns_statuses = [status.get("status", "unknown") for status in dns_checks]
    dns_success = {"records_found", "fallback_records_found", "no_records", "nxdomain"}
    dns_failures = [status for status in dns_statuses if status not in dns_success]
    if not dns_failures:
        LOG.success("ENRICHMENT DNS COMPLETE (%d record checks)", len(dns_statuses))
    elif "lookup_failed" in dns_failures:
        fallback_resolvers = sorted({
            nameserver
            for status in dns_checks
            for nameserver in status.get("nameservers", [])
        })
        details = sorted({
            str(status.get(key))
            for status in dns_checks for key in ("error", "system_error")
            if status.get(key)
        })
        LOG.warning(
            "ENRICHMENT DNS TIMEOUT/LOOKUP FAILURE "
            "(%d/%d checks; statuses=%s; public DNS tried=%s; detail=%s)",
            len(dns_failures), len(dns_statuses),
            ", ".join(sorted(set(dns_failures))),
            ", ".join(fallback_resolvers) or "not available",
            "; ".join(details)[:240] or "no resolver detail",
        )
    else:
        LOG.warning(
            "ENRICHMENT DNS LOOKUP UNAVAILABLE "
            "(%d/%d checks; statuses=%s)",
            len(dns_failures), len(dns_statuses), ", ".join(sorted(set(dns_failures))),
        )

    rdap_checks = [
        item.get("lookup_status", {}).get("rdap") or {}
        for item in domain_info + ip_info
    ]
    rdap_statuses = [status.get("status", "unknown") for status in rdap_checks]
    rdap_failures = [status for status in rdap_statuses if status not in {"available", "not_found"}]
    if not rdap_failures:
        LOG.success(
            "ENRICHMENT RDAP COMPLETE (%d available, %d not found)",
            rdap_statuses.count("available"), rdap_statuses.count("not_found"),
        )
    elif any(status in {"network_error", "retry_exhausted"} for status in rdap_failures):
        details = sorted({
            str(status.get("error")) for status in rdap_checks if status.get("error")
        })
        LOG.warning(
            "ENRICHMENT RDAP TIMEOUT/NETWORK FAILURE "
            "(%d/%d lookups; statuses=%s; detail=%s)",
            len(rdap_failures), len(rdap_statuses), ", ".join(sorted(set(rdap_failures))),
            "; ".join(details)[:240] or "no response",
        )
    else:
        LOG.warning(
            "ENRICHMENT RDAP LOOKUP FAILURE "
            "(%d/%d lookups; statuses=%s)",
            len(rdap_failures), len(rdap_statuses), ", ".join(sorted(set(rdap_failures))),
        )
    if rdap_elapsed_seconds is not None:
        LOG.info("ENRICHMENT RDAP DURATION: %.2f seconds", rdap_elapsed_seconds)


def _safe_filename(name: str | None, fallback: str) -> str:
    raw = (name or fallback).replace("\\", "/")
    raw = PurePosixPath(raw).name
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", raw).strip(" .")
    cleaned = "".join(character if ord(character) < 128 else "_" for character in cleaned)
    cleaned = re.sub(r"_+", "_", cleaned)
    cleaned = cleaned or fallback
    suffix = Path(cleaned).suffix
    stem = cleaned[:-len(suffix)] if suffix else cleaned
    if len(cleaned) > 180:
        cleaned = stem[:180 - len(suffix)] + suffix
    if re.match(r"(?i)^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)", cleaned):
        cleaned = "_" + cleaned
    return cleaned


def _filename_analysis(name: str | None, fallback: str) -> dict[str, Any]:
    original = name or fallback
    leaf = PurePosixPath(original.replace("\\", "/")).name
    final_extension = Path(leaf).suffix.casefold()
    apparent_extensions = [
        match.group(1).casefold()
        for match in re.finditer(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|rtf)(?=$|[^a-z0-9])",
                                 leaf, re.IGNORECASE)
    ]
    unusual_characters = sorted({
        f"U+{ord(character):04X}"
        for character in leaf
        if ord(character) > 127 or unicodedata.category(character) in {"Cc", "Cf", "Cs", "Zl", "Zp"}
    })
    anomalies = []
    if unusual_characters:
        anomalies.append("non_ascii_or_format_characters")
    if re.search(r"([^\x00-\x7f])\1{3,}", leaf):
        anomalies.append("repeated_unicode_filename_padding")
    if final_extension in RISKY_EXTENSIONS and any(
        f".{extension}" in leaf.casefold() for extension in apparent_extensions
    ):
        anomalies.append("apparent_document_extension_before_risky_extension")
    return {
        "original_name": original,
        "safe_staged_name": _safe_filename(original, fallback),
        "final_extension": final_extension,
        "apparent_document_extensions": apparent_extensions,
        "unusual_character_codepoints": unusual_characters[:20],
        "anomalies": anomalies,
    }


def _read_zip_member_limited(archive: zipfile.ZipFile, member: zipfile.ZipInfo,
                             password: bytes | None, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    with archive.open(member, "r", pwd=password) as stream:
        while True:
            chunk = stream.read(min(65536, limit - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ValueError(f"ZIP member exceeds decompression limit ({limit} bytes)")
            chunks.append(chunk)
    return b"".join(chunks)


class _ContainerSizeLimitError(ValueError):
    pass


class _LimitedBytesIO(io.BytesIO):
    def __init__(self, limit: int):
        super().__init__()
        self.limit = limit

    def write(self, data: bytes) -> int:
        if self.tell() + len(data) > self.limit:
            raise _ContainerSizeLimitError(
                f"Decrypted content exceeds limit ({self.limit} bytes)"
            )
        return super().write(data)


def _read_stream_limited(stream: Any, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    with stream:
        while True:
            chunk = stream.read(min(65536, limit - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ValueError(f"Container member exceeds limit ({limit} bytes)")
            chunks.append(chunk)
    return b"".join(chunks)


def _prompt_container_password(
    runtime: dict[str, Any], target: str, attempt: int,
) -> bytes | None:
    if not runtime.get("interactive"):
        return None
    LOG.info("Prompting for password to inspect %s", target)
    secret = _read_prompt(
        f"Password for {target!r} (attempt {attempt}/3; type skip or press Enter to skip): ",
        secret=True, preserve_secret=True,
    )
    if not secret or secret.strip().casefold() == "skip":
        return None
    return secret.encode("utf-8")


def _stage_container_child(
    item: dict[str, Any], member_name: str, data: bytes, root: Path,
    staged: list[dict[str, Any]], queue: list[dict[str, Any]],
    encrypted: bool = False,
    password_cache: dict[str, list[bytes]] | None = None,
) -> None:
    safe_name = _safe_filename(member_name, f"member_{len(staged) + 1}.bin")
    destination = root / f"container_{len(staged) + 1:04d}_{safe_name}"
    destination.write_bytes(data)
    archive_key = str(destination)
    child = {
        "filename": safe_name,
        "original_filename": member_name,
        "filename_analysis": _filename_analysis(
            member_name, f"member_{len(staged) + 1}.bin"
        ),
        "staged_path": str(destination),
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "content_type": mimetypes.guess_type(safe_name)[0],
        "message_depth": item.get("message_depth", 0),
        "from_zip": None,
        "from_container": item["filename"],
        "encrypted": encrypted,
        "archive_depth": item["archive_depth"] + 1,
        "_archive_key": archive_key,
        "_encrypted_archive_key": item["_archive_key"] if encrypted else None,
    }
    if password_cache is not None:
        inherited_passwords = password_cache.get(str(item["_archive_key"]), [])
        if inherited_passwords:
            password_cache[archive_key] = list(inherited_passwords)
    staged.append(child)
    queue.append(child)


def _safe_container_member_name(name: str) -> bool:
    normalized = name.replace("\\", "/")
    member_path = PurePosixPath(normalized)
    return bool(
        normalized and member_path.parts and not member_path.is_absolute()
        and not any(part in {"", ".", ".."} for part in member_path.parts)
        and ":" not in member_path.parts[0]
    )


def _stage_nonzip_container(
    item: dict[str, Any], root: Path, staged: list[dict[str, Any]],
    queue: list[dict[str, Any]], runtime: dict[str, Any],
    password_cache: dict[str, list[bytes]], max_entries: int,
    max_member_size: int, max_total_size: int, max_depth: int,
    total_unpacked: int,
) -> tuple[bool, int]:
    path = Path(item["staged_path"])
    with path.open("rb") as stream:
        magic = stream.read(8)
    archive_key = str(item["_archive_key"])
    if not any(magic.startswith(marker) for marker in (
        b"%PDF-", OLE_CFB_MAGIC, b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c",
    )):
        return False, total_unpacked
    archive_passwords = password_cache.setdefault(archive_key, [])

    if magic.startswith(b"%PDF-"):
        try:
            import pypdf
        except ImportError:
            raw = path.read_bytes()
            if b"/Encrypt" in raw:
                item["encrypted"] = True
                item["_encrypted_archive_key"] = archive_key
                item["container_inspection_status"] = "parser_unavailable"
                LOG.warning("Encrypted PDF parser unavailable for %s; member remains uninspected",
                            item["filename"])
            return True, total_unpacked
        try:
            reader = pypdf.PdfReader(str(path), strict=False)
            if not reader.is_encrypted:
                item["container_inspection_status"] = "not_encrypted"
                return True, total_unpacked
        except (OSError, ValueError, pypdf.errors.PdfReadError) as exc:
            item["container_inspection_status"] = "inspection_error"
            LOG.warning("Could not inspect PDF encryption for %s: %s", item["filename"], exc)
            return True, total_unpacked

        item["encrypted"] = True
        item["_encrypted_archive_key"] = archive_key
        item["container_type"] = "PDF"
        extracted_pdf: bytes | None = None

        def decrypt_pdf(password: bytes) -> bytes:
            pdf_reader = pypdf.PdfReader(str(path), strict=False)
            if not pdf_reader.decrypt(password.decode("utf-8")):
                raise ValueError("password did not decrypt the PDF")
            output = _LimitedBytesIO(max_member_size)
            writer = pypdf.PdfWriter()
            writer.append_pages_from_reader(pdf_reader)
            writer.write(output)
            return output.getvalue()

        for cached_password in archive_passwords:
            try:
                extracted_pdf = decrypt_pdf(cached_password)
                break
            except _ContainerSizeLimitError as exc:
                item["container_inspection_status"] = "skipped_size_limit"
                LOG.warning("Skipping decrypted PDF %s: %s", item["filename"], exc)
                break
            except (OSError, ValueError, pypdf.errors.PdfReadError):
                continue
        if (
            extracted_pdf is None and not archive_passwords
            and item.get("container_inspection_status") != "skipped_size_limit"
        ):
            try:
                extracted_pdf = decrypt_pdf(b"")
            except _ContainerSizeLimitError as exc:
                item["container_inspection_status"] = "skipped_size_limit"
                LOG.warning("Skipping decrypted PDF %s: %s", item["filename"], exc)
            except (OSError, ValueError, pypdf.errors.PdfReadError):
                pass
        if (
            extracted_pdf is None and runtime.get("interactive")
            and item.get("container_inspection_status") != "skipped_size_limit"
        ):
            for attempt in range(1, 4):
                password = _prompt_container_password(
                    runtime, item["filename"], attempt
                )
                if password is None:
                    item["container_inspection_status"] = "password_skipped"
                    break
                try:
                    extracted_pdf = decrypt_pdf(password)
                    if password not in archive_passwords:
                        archive_passwords.append(password)
                    break
                except _ContainerSizeLimitError as exc:
                    item["container_inspection_status"] = "skipped_size_limit"
                    LOG.warning("Skipping decrypted PDF %s: %s", item["filename"], exc)
                    break
                except (OSError, ValueError, pypdf.errors.PdfReadError) as exc:
                    if attempt < 3:
                        LOG.warning("Password did not decrypt PDF %s", item["filename"])
                    else:
                        LOG.warning("Could not decrypt PDF %s: %s", item["filename"], exc)
        elif (
            extracted_pdf is None and not runtime.get("interactive")
            and item.get("container_inspection_status") != "skipped_size_limit"
        ):
            item["container_inspection_status"] = "undecrypted_noninteractive"
        if extracted_pdf is not None:
            if len(extracted_pdf) > max_total_size - total_unpacked:
                item["container_inspection_status"] = "skipped_total_size_limit"
            else:
                item["container_inspection_status"] = "decrypted_and_staged"
                name = f"{Path(item['filename']).stem}_decrypted.pdf"
                _stage_container_child(
                    item, name, extracted_pdf, root, staged, queue, encrypted=True,
                    password_cache=password_cache,
                )
                total_unpacked += len(extracted_pdf)
        elif item.get("container_inspection_status") not in {
            "password_skipped", "undecrypted_noninteractive", "skipped_size_limit",
        }:
            item["container_inspection_status"] = "undecrypted"
        LOG.info("Encrypted PDF inspection %s: %s",
                 item["container_inspection_status"], item["filename"])
        return True, total_unpacked

    if magic.startswith(OLE_CFB_MAGIC):
        try:
            from msoffcrypto import OfficeFile
            from msoffcrypto.exceptions import DecryptionError, FileFormatError
        except ImportError:
            raw = path.read_bytes()
            markers = ("EncryptedPackage", "EncryptionInfo")
            if any(marker.encode("utf-16-le") in raw for marker in markers):
                item["encrypted"] = True
                item["_encrypted_archive_key"] = archive_key
                item["container_inspection_status"] = "parser_unavailable"
                LOG.warning("Encrypted Office parser unavailable for %s", item["filename"])
            return True, total_unpacked
        try:
            with path.open("rb") as stream:
                office = OfficeFile(stream)
                if not office.is_encrypted():
                    item["container_inspection_status"] = "not_encrypted"
                    return True, total_unpacked
        except (OSError, ValueError, FileFormatError) as exc:
            item["container_inspection_status"] = "not_supported_or_invalid"
            LOG.debug("OLE file is not an encrypted Office document (%s): %s",
                      item["filename"], exc)
            return True, total_unpacked

        item["encrypted"] = True
        item["_encrypted_archive_key"] = archive_key
        item["container_type"] = "encrypted Office document"

        def decrypt_office(password: bytes) -> bytes:
            with path.open("rb") as stream:
                office_file = OfficeFile(stream)
                office_file.load_key(password=password.decode("utf-8"), verify_password=True)
                output = _LimitedBytesIO(max_member_size)
                office_file.decrypt(output)
                return output.getvalue()

        decrypted_data = None
        for cached_password in archive_passwords:
            try:
                decrypted_data = decrypt_office(cached_password)
                break
            except _ContainerSizeLimitError as exc:
                item["container_inspection_status"] = "skipped_size_limit"
                LOG.warning("Skipping decrypted Office file %s: %s", item["filename"], exc)
                break
            except (DecryptionError, FileFormatError, OSError, ValueError):
                continue
        if (
            decrypted_data is None and not archive_passwords
            and item.get("container_inspection_status") != "skipped_size_limit"
        ):
            try:
                decrypted_data = decrypt_office(b"")
            except _ContainerSizeLimitError as exc:
                item["container_inspection_status"] = "skipped_size_limit"
                LOG.warning("Skipping decrypted Office file %s: %s", item["filename"], exc)
            except (DecryptionError, FileFormatError, OSError, ValueError):
                pass
        if (
            decrypted_data is None and runtime.get("interactive")
            and item.get("container_inspection_status") != "skipped_size_limit"
        ):
            for attempt in range(1, 4):
                password = _prompt_container_password(
                    runtime, item["filename"], attempt
                )
                if password is None:
                    item["container_inspection_status"] = "password_skipped"
                    break
                try:
                    decrypted_data = decrypt_office(password)
                    if password not in archive_passwords:
                        archive_passwords.append(password)
                    break
                except _ContainerSizeLimitError as exc:
                    item["container_inspection_status"] = "skipped_size_limit"
                    LOG.warning(
                        "Skipping decrypted Office file %s: %s", item["filename"], exc
                    )
                    break
                except (DecryptionError, FileFormatError, OSError, ValueError) as exc:
                    if attempt < 3:
                        LOG.warning("Password did not decrypt Office file %s", item["filename"])
                    else:
                        LOG.warning("Could not decrypt Office file %s: %s",
                                    item["filename"], exc)
        elif (
            decrypted_data is None and not runtime.get("interactive")
            and item.get("container_inspection_status") != "skipped_size_limit"
        ):
            item["container_inspection_status"] = "undecrypted_noninteractive"
        if decrypted_data is not None:
            if len(decrypted_data) > max_total_size - total_unpacked:
                item["container_inspection_status"] = "skipped_total_size_limit"
            else:
                item["container_inspection_status"] = "decrypted_and_staged"
                _stage_container_child(
                    item, item["filename"], decrypted_data, root, staged, queue,
                    encrypted=True, password_cache=password_cache,
                )
                total_unpacked += len(decrypted_data)
        elif item.get("container_inspection_status") not in {
            "password_skipped", "undecrypted_noninteractive", "skipped_size_limit",
        }:
            item["container_inspection_status"] = "undecrypted"
        LOG.info("Encrypted Office inspection %s: %s",
                 item["container_inspection_status"], item["filename"])
        return True, total_unpacked

    if magic.startswith(b"Rar!\x1a\x07"):
        item["container_type"] = "RAR archive"
        if item["archive_depth"] >= max_depth:
            item["container_inspection_status"] = "skipped_depth_limit"
            return True, total_unpacked
        try:
            import rarfile
        except ImportError:
            item["container_inspection_status"] = "parser_unavailable"
            LOG.warning("RAR parser unavailable for %s; archive remains uninspected",
                        item["filename"])
            return True, total_unpacked
        try:
            with rarfile.RarFile(path) as archive:
                try:
                    all_members = archive.infolist()
                except rarfile.PasswordRequired:
                    item["encrypted"] = True
                    item["_encrypted_archive_key"] = archive_key
                    all_members = None
                    for cached_password in archive_passwords:
                        try:
                            archive.setpassword(cached_password.decode("utf-8"))
                            all_members = archive.infolist()
                            break
                        except rarfile.Error:
                            continue
                    if all_members is None and runtime.get("interactive"):
                        for attempt in range(1, 4):
                            password = _prompt_container_password(
                                runtime, item["filename"], attempt
                            )
                            if password is None:
                                item["container_inspection_status"] = "password_skipped"
                                break
                            try:
                                archive.setpassword(password.decode("utf-8"))
                                all_members = archive.infolist()
                                if password not in archive_passwords:
                                    archive_passwords.append(password)
                                break
                            except rarfile.Error:
                                if attempt < 3:
                                    LOG.warning(
                                        "Password did not unlock RAR archive %s",
                                        item["filename"],
                                    )
                    elif all_members is None and not runtime.get("interactive"):
                        item["container_inspection_status"] = "undecrypted_noninteractive"
                if all_members is None:
                    if item.get("container_inspection_status") not in {
                        "password_skipped", "undecrypted_noninteractive",
                    }:
                        item["container_inspection_status"] = "undecrypted"
                    return True, total_unpacked
                members = [member for member in all_members if not member.is_dir()]
                reports: list[dict[str, Any]] = []
                item["container_members"] = reports
                archive_encrypted = archive.needs_password()
                item["encrypted"] = bool(archive_encrypted)
                if archive_encrypted:
                    item["_encrypted_archive_key"] = archive_key
                for member in members:
                    report = {
                        "name": member.filename, "size": member.file_size,
                        "encrypted": bool(archive_encrypted or member.needs_password()),
                        "inspection_status": "pending",
                    }
                    if report["encrypted"]:
                        item["encrypted"] = True
                        item["_encrypted_archive_key"] = archive_key
                    reports.append(report)
                    if len(staged) >= max_entries:
                        report["inspection_status"] = "skipped_entry_limit"
                        continue
                    if member.file_size > max_member_size or total_unpacked + member.file_size > max_total_size:
                        report["inspection_status"] = "skipped_size_limit"
                        continue

                    encrypted = report["encrypted"]
                    extracted = None
                    passwords = list(archive_passwords) if encrypted else [None]
                    for password in passwords:
                        try:
                            extracted = _read_stream_limited(
                                archive.open(
                                    member.filename,
                                    pwd=password.decode("utf-8") if password else None,
                                ),
                                max_member_size,
                            )
                            break
                        except (rarfile.Error, OSError, EOFError, ValueError):
                            continue
                    if extracted is None and encrypted and runtime.get("interactive"):
                        for attempt in range(1, 4):
                            password = _prompt_container_password(
                                runtime,
                                f"{item['filename']} > {member.filename}",
                                attempt,
                            )
                            if password is None:
                                report["inspection_status"] = "password_skipped"
                                break
                            try:
                                extracted = _read_stream_limited(
                                    archive.open(
                                        member.filename,
                                        pwd=password.decode("utf-8"),
                                    ),
                                    max_member_size,
                                )
                                if password not in archive_passwords:
                                    archive_passwords.append(password)
                                break
                            except (rarfile.Error, OSError, EOFError, ValueError):
                                if attempt < 3:
                                    LOG.warning(
                                        "Password did not decrypt RAR member %s",
                                        member.filename,
                                    )
                    elif extracted is None and encrypted:
                        report["inspection_status"] = "undecrypted_noninteractive"
                    if extracted is None:
                        if report["inspection_status"] == "pending":
                            report["inspection_status"] = "undecrypted" if encrypted else "inspection_error"
                        if not encrypted and report["inspection_status"] == "inspection_error":
                            LOG.warning(
                                "Could not inspect RAR member %s from %s; the required extraction tool may be unavailable",
                                member.filename, item["filename"],
                            )
                        continue
                    if total_unpacked + len(extracted) > max_total_size:
                        report["inspection_status"] = "skipped_total_size_limit"
                        continue
                    report["inspection_status"] = "staged"
                    _stage_container_child(
                        item, member.filename, extracted, root, staged, queue,
                        encrypted=encrypted, password_cache=password_cache,
                    )
                    total_unpacked += len(extracted)
                item["container_inspection_status"] = "inspected"
                return True, total_unpacked
        except rarfile.PasswordRequired as exc:
            item["encrypted"] = True
            item["_encrypted_archive_key"] = archive_key
            item["container_inspection_status"] = "password_required_header_encryption"
            LOG.warning(
                "RAR header encryption prevents this parser from listing %s; "
                "archive remains uninspected: %s",
                item["filename"], exc,
            )
            return True, total_unpacked
        except (rarfile.Error, OSError, EOFError, ValueError, RuntimeError) as exc:
            item["container_inspection_status"] = "container_read_failed"
            LOG.warning("Could not inspect RAR archive %s: %s", item["filename"], exc)
            return True, total_unpacked

    if magic.startswith(b"7z\xbc\xaf\x27\x1c"):
        item["container_type"] = "7-Zip archive"
        if item["archive_depth"] >= max_depth:
            item["container_inspection_status"] = "skipped_depth_limit"
            return True, total_unpacked
        try:
            import py7zr
            from py7zr.io import BytesIOFactory
        except ImportError:
            item["container_inspection_status"] = "parser_unavailable"
            LOG.warning("7-Zip parser unavailable for %s; archive remains uninspected",
                        item["filename"])
            return True, total_unpacked
        item["container_members"] = []

        def list_7z(password: bytes | None) -> list[Any]:
            with py7zr.SevenZipFile(
                path, mode="r",
                password=password.decode("utf-8") if password else None,
                max_extract_size=max_member_size,
            ) as archive:
                return archive.list()

        infos = None
        archive_password = None
        try:
            infos = list_7z(None)
        except py7zr.exceptions.PasswordRequired:
            item["encrypted"] = True
            item["_encrypted_archive_key"] = archive_key
            for cached_password in archive_passwords:
                try:
                    infos = list_7z(cached_password)
                    archive_password = cached_password
                    break
                except (py7zr.exceptions.PasswordRequired, py7zr.exceptions.ArchiveError):
                    continue
            if infos is None and runtime.get("interactive"):
                for attempt in range(1, 4):
                    password = _prompt_container_password(runtime, item["filename"], attempt)
                    if password is None:
                        item["container_inspection_status"] = "password_skipped"
                        break
                    try:
                        infos = list_7z(password)
                        archive_password = password
                        if password not in archive_passwords:
                            archive_passwords.append(password)
                        break
                    except (py7zr.exceptions.PasswordRequired, py7zr.exceptions.ArchiveError):
                        if attempt < 3:
                            LOG.warning("Password did not unlock 7-Zip archive %s", item["filename"])
            elif infos is None and not runtime.get("interactive"):
                item["container_inspection_status"] = "undecrypted_noninteractive"
        except (py7zr.exceptions.ArchiveError, OSError, ValueError) as exc:
            item["container_inspection_status"] = "container_read_failed"
            LOG.warning("Could not inspect 7-Zip archive %s: %s", item["filename"], exc)
            return True, total_unpacked
        if infos is None:
            if item.get("container_inspection_status") not in {
                "password_skipped", "undecrypted_noninteractive",
            }:
                item["container_inspection_status"] = "undecrypted"
            return True, total_unpacked

        for info in infos:
            if info.is_directory or info.is_symlink:
                continue
            report = {
                "name": info.filename, "size": info.uncompressed,
                "encrypted": bool(item.get("encrypted")),
                "inspection_status": "pending",
            }
            item["container_members"].append(report)
            if not _safe_container_member_name(info.filename):
                report["inspection_status"] = "skipped_unsafe_path"
                continue
            if len(staged) >= max_entries:
                report["inspection_status"] = "skipped_entry_limit"
                continue
            if info.uncompressed > max_member_size or total_unpacked + info.uncompressed > max_total_size:
                report["inspection_status"] = "skipped_size_limit"
                continue

            def extract_7z(password: bytes | None) -> bytes:
                factory = BytesIOFactory(max_member_size)
                with py7zr.SevenZipFile(
                    path, mode="r",
                    password=password.decode("utf-8") if password else None,
                    max_extract_size=max_member_size,
                ) as archive:
                    archive.extract(targets=[info.filename], factory=factory)
                output = factory.get(info.filename)
                output.seek(0)
                return output.read(max_member_size + 1)

            extracted = None
            member_encrypted = bool(item.get("encrypted"))
            passwords = (
                [archive_password] if archive_password is not None
                else list(archive_passwords) + [None]
            )
            for password in passwords:
                try:
                    extracted = extract_7z(password)
                    break
                except py7zr.exceptions.PasswordRequired:
                    member_encrypted = True
                    break
                except (py7zr.exceptions.ArchiveError, OSError, ValueError, RuntimeError):
                    continue
            report["encrypted"] = member_encrypted
            if member_encrypted:
                item["encrypted"] = True
                item["_encrypted_archive_key"] = archive_key
            if extracted is None and member_encrypted and runtime.get("interactive"):
                for attempt in range(1, 4):
                    password = _prompt_container_password(
                        runtime, f"{item['filename']} > {info.filename}", attempt
                    )
                    if password is None:
                        report["inspection_status"] = "password_skipped"
                        break
                    try:
                        extracted = extract_7z(password)
                        if password not in archive_passwords:
                            archive_passwords.append(password)
                        break
                    except (py7zr.exceptions.PasswordRequired,
                            py7zr.exceptions.ArchiveError, OSError, ValueError, RuntimeError):
                        if attempt < 3:
                            LOG.warning("Password did not decrypt 7-Zip member %s", info.filename)
            elif extracted is None and member_encrypted:
                report["inspection_status"] = "undecrypted_noninteractive"
            if extracted is None:
                if report["inspection_status"] == "pending":
                    report["inspection_status"] = "undecrypted" if member_encrypted else "inspection_error"
                continue
            if len(extracted) > max_member_size:
                report["inspection_status"] = "skipped_size_limit"
                continue
            report["encrypted"] = member_encrypted
            report["inspection_status"] = "staged"
            _stage_container_child(
                item, info.filename, extracted, root, staged, queue,
                encrypted=member_encrypted, password_cache=password_cache,
            )
            total_unpacked += len(extracted)
            if member_encrypted:
                item["encrypted"] = True
                item["_encrypted_archive_key"] = archive_key
        item["container_inspection_status"] = "inspected"
        return True, total_unpacked

    return False, total_unpacked


def _extract_strings_and_hits(data: bytes, keywords: list[str],
                              max_hits: int = 5000) -> tuple[list[str], list[dict[str, str]]]:
    strings: list[str] = []
    seen_strings: set[str] = set()
    for pattern, encoding in ((ASCII_RUN_RE, "ascii"), (UTF16LE_RUN_RE, "utf-16-le")):
        for match in pattern.findall(data):
            text = match.decode(encoding, errors="ignore").strip()
            if text and text not in seen_strings:
                strings.append(text)
                seen_strings.add(text)
    searchable = "\n".join(strings)
    lowered = searchable.casefold()
    hits: list[dict[str, str]] = []
    for keyword in keywords:
        start = 0
        needle = keyword.casefold()
        while needle and (found := lowered.find(needle, start)) >= 0:
            category = (
                "low_weight_context" if needle in CONTEXT_ONLY_KEYWORDS
                else "high_signal" if needle in HIGH_SIGNAL_KEYWORDS
                else "indicator"
            )
            hits.append({
                "keyword": keyword,
                "category": category,
                "context": searchable[max(0, found - 90):min(len(searchable), found + len(needle) + 90)],
            })
            start = found + len(needle)
            if len(hits) >= max_hits:
                return strings, hits
    return strings, hits


def _office_container_inspection(path: Path, extension: str, data: bytes,
                                 keywords: list[str], max_entries: int = 1000,
                                 max_member_size: int = 100_000_000,
                                 max_total_size: int = 250_000_000) -> dict[str, Any]:
    """Inspect bounded Office/ODF container metadata and active-content indicators."""
    extension_format = OFFICE_FORMAT_BY_EXTENSION.get(extension)
    ole_detected = data.startswith(OLE_CFB_MAGIC)
    detection_basis = []
    if extension_format:
        detection_basis.append("extension")
    if ole_detected:
        detection_basis.append("ole_magic")

    result: dict[str, Any] = {
        "is_office_odf": False,
        "format": None,
        "detection_basis": detection_basis,
        "container_type": "ole_compound" if ole_detected else "not_zip",
        "inspection_status": "not_applicable",
        "limits": {
            "max_entries": max_entries,
            "max_member_uncompressed_bytes": max_member_size,
            "max_total_uncompressed_bytes": max_total_size,
        },
        "entry_count": 0,
        "entries_inspected": 0,
        "entries_omitted_by_limit": 0,
        "macro_enabled_extension": extension in MACRO_ENABLED_OFFICE_EXTENSIONS,
        "vba_project_entries": [],
        "macro_project_present": False,
        "external_relationships": [],
        "external_target_count": 0,
        "xlink_hrefs": [],
        "active_content_present": False,
        "suspicious_keyword_hit_count": 0,
        "suspicious_keyword_hits": [],
        "context_keyword_hit_count": 0,
        "inspection_errors": [],
    }

    try:
        is_zip = zipfile.is_zipfile(path)
    except OSError as exc:
        result["inspection_status"] = "container_check_failed"
        result["inspection_errors"].append(str(exc))
        return result
    if not is_zip:
        result["is_office_odf"] = bool(extension_format or ole_detected)
        result["format"] = extension_format or (
            "OLE compound document (Office format not confirmed)" if ole_detected else None
        )
        if result["is_office_odf"]:
            result["inspection_status"] = "ole_structural_scan_only" if ole_detected else "not_a_zip_container"
        return result

    result["container_type"] = "zip"
    try:
        with zipfile.ZipFile(path) as archive:
            all_members = [member for member in archive.infolist() if not member.is_dir()]
            result["entry_count"] = len(all_members)
            members = all_members[:max_entries]
            result["entries_omitted_by_limit"] = max(0, len(all_members) - len(members))
            names = {member.filename.replace("\\", "/").casefold() for member in members}
            internal_format = None
            for marker, detected_format in OFFICE_ZIP_MARKERS.items():
                if marker in names:
                    internal_format = detected_format
                    break
            if internal_format:
                detection_basis.append("zip_internal_entries")
            result["detection_basis"] = list(dict.fromkeys(detection_basis))
            result["is_office_odf"] = bool(extension_format or internal_format or ole_detected)
            if not result["is_office_odf"]:
                return result
            result["format"] = extension_format or internal_format or (
                "Office/ODF ZIP container (internal format not identified)"
            )
            result["inspection_status"] = "inspected"

            total_read = 0
            external_relationships: list[dict[str, str]] = []
            xlink_hrefs: list[dict[str, Any]] = []
            vba_entries: list[str] = []
            keyword_counts: Counter[tuple[str, str]] = Counter()
            keyword_evidence: dict[tuple[str, str], dict[str, Any]] = {}
            inspection_errors: list[dict[str, str]] = []

            def record_keyword_hits(member_name: str, entry_hits: list[dict[str, str]]) -> None:
                for hit in entry_hits:
                    if hit["category"] == "low_weight_context":
                        result["context_keyword_hit_count"] += 1
                        continue
                    key = (hit["keyword"], hit["category"])
                    keyword_counts[key] += 1
                    evidence = keyword_evidence.setdefault(key, {
                        "keyword": hit["keyword"],
                        "category": hit["category"],
                        "hit_count": 0,
                        "entries": [],
                        "contexts": [],
                    })
                    evidence["hit_count"] += 1
                    if member_name not in evidence["entries"] and len(evidence["entries"]) < 5:
                        evidence["entries"].append(member_name)
                    context = hit["context"][:180]
                    if context not in evidence["contexts"] and len(evidence["contexts"]) < 2:
                        evidence["contexts"].append(context)

            for member in members:
                member_name = member.filename.replace("\\", "/")
                member_lower = member_name.casefold()
                member_extension = Path(member_lower).suffix
                is_vba_project = member_lower.endswith("vbaproject.bin")
                if is_vba_project and len(vba_entries) < 100:
                    vba_entries.append(member_name)
                if member_extension not in OFFICE_TEXT_ENTRY_EXTENSIONS and not is_vba_project:
                    continue
                if member.file_size > max_member_size or total_read + member.file_size > max_total_size:
                    if len(inspection_errors) < 20:
                        inspection_errors.append({
                            "entry": member_name,
                            "error": "entry or cumulative uncompressed size limit exceeded",
                        })
                    continue
                try:
                    member_data = _read_zip_member_limited(archive, member, None, max_member_size)
                except (OSError, RuntimeError, ValueError, zipfile.BadZipFile) as exc:
                    if len(inspection_errors) < 20:
                        inspection_errors.append({"entry": member_name, "error": str(exc)})
                    continue
                total_read += len(member_data)
                result["entries_inspected"] += 1
                if is_vba_project:
                    _, entry_hits = _extract_strings_and_hits(member_data, keywords)
                    record_keyword_hits(member_name, entry_hits)
                    continue

                if member_data.startswith((b"\xff\xfe", b"\xfe\xff")):
                    text = member_data.decode("utf-16", errors="replace")
                elif member_data.count(b"\x00") > max(2, len(member_data) // 20):
                    text = member_data.decode("utf-16-le", errors="replace")
                else:
                    text = member_data.decode("utf-8-sig", errors="replace")

                if member_extension == ".rels":
                    for tag in RELATIONSHIP_TAG_RE.findall(text):
                        attributes = {
                            match.group(1).casefold(): match.group(2) if match.group(2) is not None else match.group(3)
                            for match in XML_ATTRIBUTE_RE.finditer(tag)
                        }
                        target = attributes.get("target")
                        if target and attributes.get("targetmode", "").casefold() == "external":
                            if len(external_relationships) < 100:
                                external_relationships.append({
                                    "entry": member_name,
                                    "target": target[:1000],
                                    "relationship_type": attributes.get("type", "")[:300],
                                })
                for match in XLINK_HREF_RE.finditer(text):
                    target = match.group(1) if match.group(1) is not None else match.group(2)
                    if target and len(xlink_hrefs) < 100:
                        try:
                            is_external = bool(urlparse(target).scheme or target.startswith("//"))
                        except ValueError:
                            is_external = False
                        xlink_hrefs.append({
                            "entry": member_name,
                            "target": target[:1000],
                            "external": is_external,
                        })

                _, entry_hits = _extract_strings_and_hits(member_data, keywords)
                record_keyword_hits(member_name, entry_hits)

            result["vba_project_entries"] = vba_entries
            result["macro_project_present"] = bool(vba_entries)
            result["external_relationships"] = external_relationships
            result["external_target_count"] = (
                len(external_relationships) + sum(link["external"] for link in xlink_hrefs)
            )
            result["xlink_hrefs"] = xlink_hrefs
            result["suspicious_keyword_hit_count"] = sum(keyword_counts.values())
            result["suspicious_keyword_hits"] = [
                keyword_evidence[key] for key in sorted(keyword_evidence)
            ][:100]
            result["active_content_present"] = bool(
                result["macro_project_present"] or result["external_target_count"]
                or result["suspicious_keyword_hit_count"]
            )
            result["inspection_errors"] = inspection_errors
            if result["entries_omitted_by_limit"]:
                LOG.warning("Office/ODF entry limit reached for %s", path.name)
    except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
        result["inspection_status"] = "container_read_failed"
        result["inspection_errors"].append(str(exc))
    return result


def stage_and_unpack_zip(attachments: list[dict[str, Any]], runtime: dict[str, Any],
                         max_entries: int = 1000, max_member_size: int = 100_000_000,
                         max_total_size: int = 250_000_000, max_depth: int = 2) -> dict[str, Any]:
    """Safely stage attachments and bounded ZIP members; caller must cleanup returned temp context."""
    temp_ctx = tempfile.TemporaryDirectory(prefix="phish_triage_")
    root = Path(temp_ctx.name)
    staged: list[dict[str, Any]] = []
    total_unpacked = 0
    password_cache: dict[str, list[bytes]] = {}
    try:
        for idx, attachment in enumerate(attachments, start=1):
            original_name = attachment.get("filename") or f"attachment_{idx}.bin"
            name = _safe_filename(original_name, f"attachment_{idx}.bin")
            path = root / f"{idx:04d}_{name}"
            data = attachment.get("data") or b""
            path.write_bytes(data)
            staged.append({
                "filename": name, "original_filename": original_name,
                "filename_analysis": _filename_analysis(original_name, f"attachment_{idx}.bin"),
                "staged_path": str(path), "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data), "content_type": attachment.get("content_type"),
                "message_depth": attachment.get("message_depth", 0), "from_zip": None,
                "encrypted": False, "archive_depth": 0, "_archive_key": str(path),
            })
        queue = list(staged)
        index = 0
        while index < len(queue) and len(staged) < max_entries:
            item = queue[index]
            index += 1
            handled_container, total_unpacked = _stage_nonzip_container(
                item, root, staged, queue, runtime, password_cache, max_entries,
                max_member_size, max_total_size, max_depth, total_unpacked,
            )
            if handled_container:
                continue
            if not zipfile.is_zipfile(item["staged_path"]):
                continue
            if item["archive_depth"] >= max_depth:
                item["_zip_inspection_status"] = "skipped_depth_limit"
                continue
            try:
                with zipfile.ZipFile(item["staged_path"]) as archive:
                    item["_zip_inspection_status"] = "inspected"
                    members = [member for member in archive.infolist() if not member.is_dir()]
                    member_reports = [{
                        "name": member.filename, "size": member.file_size,
                        "compressed_size": member.compress_size,
                        "encrypted": bool(member.flag_bits & 0x1),
                        "risky_extension": Path(member.filename).suffix.lower() in RISKY_EXTENSIONS,
                        "inspection_status": "pending",
                    } for member in members]
                    item["zip_members"] = member_reports
                    encrypted = [member for member in members if member.flag_bits & 0x1]
                    if encrypted:
                        item["encrypted"] = True
                        item["_encrypted_archive_key"] = item["_archive_key"]
                        item["container_type"] = "ZIP archive"
                        item["container_inspection_status"] = "encrypted_members"
                        LOG.warning("Encrypted ZIP detected (%s); password is needed to inspect protected members",
                                    item["filename"])
                    for member_index, member in enumerate(members):
                        member_report = member_reports[member_index]
                        if len(staged) >= max_entries:
                            for remaining in member_reports[member_index:]:
                                remaining["inspection_status"] = "skipped_entry_limit"
                            LOG.warning("ZIP entry limit (%d) reached; remaining entries skipped", max_entries)
                            break
                        if member.file_size > max_member_size or total_unpacked + member.file_size > max_total_size:
                            member_report["inspection_status"] = "skipped_size_limit"
                            LOG.warning("Skipping oversized ZIP member %s (%d bytes)", member.filename, member.file_size)
                            continue
                        extracted = None
                        is_encrypted = bool(member.flag_bits & 0x1)
                        if is_encrypted:
                            archive_passwords = password_cache.setdefault(
                                str(item["_archive_key"]), []
                            )
                            for cached_password in archive_passwords:
                                try:
                                    extracted = _read_zip_member_limited(
                                        archive, member, cached_password, max_member_size
                                    )
                                    break
                                except ValueError as exc:
                                    member_report["inspection_status"] = "skipped_size_limit"
                                    LOG.warning(
                                        "Skipping encrypted ZIP member %s: %s",
                                        member.filename, exc,
                                    )
                                    break
                                except (RuntimeError, zipfile.BadZipFile, EOFError):
                                    continue
                            if (
                                extracted is None
                                and member_report["inspection_status"] == "pending"
                                and runtime.get("interactive")
                            ):
                                for attempt in range(3):
                                    LOG.info("Prompting for password to inspect encrypted ZIP member %s",
                                             f"{item['filename']} > {member.filename}")
                                    secret = _read_prompt(
                                        f"Password for {item['filename']} > {member.filename!r} "
                                        f"(attempt {attempt + 1}/3; type skip or press Enter to skip): ",
                                        secret=True,
                                        preserve_secret=True,
                                    )
                                    if not secret or secret.strip().casefold() == "skip":
                                        member_report["inspection_status"] = "password_skipped"
                                        LOG.info("ZIP member password prompt skipped")
                                        break
                                    password = secret.encode("utf-8")
                                    try:
                                        extracted = _read_zip_member_limited(
                                            archive, member, password, max_member_size
                                        )
                                        if password not in archive_passwords:
                                            archive_passwords.append(password)
                                        break
                                    except ValueError as exc:
                                        member_report["inspection_status"] = "skipped_size_limit"
                                        LOG.warning(
                                            "Skipping encrypted ZIP member %s: %s",
                                            member.filename, exc,
                                        )
                                        break
                                    except (RuntimeError, zipfile.BadZipFile, EOFError):
                                        if attempt + 1 < 3:
                                            LOG.warning("Password did not decrypt ZIP member %s",
                                                        member.filename)
                            elif (
                                extracted is None
                                and member_report["inspection_status"] == "pending"
                                and not runtime.get("interactive")
                            ):
                                member_report["inspection_status"] = "undecrypted_noninteractive"
                                LOG.info("Skipping password-protected ZIP member in non-interactive mode")
                        else:
                            try:
                                extracted = _read_zip_member_limited(
                                    archive, member, None, max_member_size
                                )
                            except ValueError as exc:
                                member_report["inspection_status"] = "skipped_size_limit"
                                LOG.warning("Skipping ZIP member %s: %s", member.filename, exc)
                                continue
                            except (RuntimeError, zipfile.BadZipFile, EOFError) as exc:
                                member_report["inspection_status"] = "inspection_error"
                                member_report["inspection_error"] = str(exc)
                                LOG.warning("Could not read ZIP member %s: %s", member.filename, exc)
                                continue
                        if extracted is None:
                            if is_encrypted and member_report["inspection_status"] == "pending":
                                member_report["inspection_status"] = "undecrypted"
                            if is_encrypted and member_report["inspection_status"] in {
                                "undecrypted", "undecrypted_noninteractive",
                            }:
                                LOG.warning("Could not decrypt ZIP member %s; it remains uninspected", member.filename)
                            continue
                        if total_unpacked + len(extracted) > max_total_size:
                            member_report["inspection_status"] = "skipped_total_size_limit"
                            continue
                        member_report["inspection_status"] = "staged"
                        total_unpacked += len(extracted)
                        member_name = _safe_filename(member.filename, f"member_{member_index + 1}.bin")
                        dest = root / f"zip_{len(staged) + 1:04d}_{member_name}"
                        dest.write_bytes(extracted)
                        child = {
                            "filename": member_name, "original_filename": member.filename,
                            "filename_analysis": _filename_analysis(
                                member.filename, f"member_{member_index + 1}.bin"
                            ),
                            "staged_path": str(dest),
                            "sha256": hashlib.sha256(extracted).hexdigest(), "size": len(extracted),
                            "content_type": mimetypes.guess_type(member_name)[0],
                            "message_depth": item.get("message_depth", 0), "from_zip": item["filename"],
                            "encrypted": is_encrypted, "archive_depth": item["archive_depth"] + 1,
                            "_archive_key": str(dest),
                            "_encrypted_archive_key": item["_archive_key"] if is_encrypted else None,
                        }
                        inherited_passwords = password_cache.get(
                            str(item["_archive_key"]), []
                        )
                        if inherited_passwords:
                            password_cache[str(dest)] = list(inherited_passwords)
                        staged.append(child)
                        queue.append(child)
            except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
                LOG.warning("Could not inspect ZIP %s: %s", item["filename"], exc)
        return {"temp_context": temp_ctx, "stage_dir": str(root), "items": staged}
    except Exception:
        temp_ctx.cleanup()
        raise


def detect_file_type_and_scan(item: dict[str, Any], keywords: list[str],
                              yara_rules: list[dict[str, Any]]) -> dict[str, Any]:
    """Detect artifact type and inspect arbitrary bytes, strings, formats, and YARA rules."""
    path = Path(item["staged_path"])
    data = path.read_bytes()
    extension = path.suffix.lower()
    mime = item.get("content_type") or mimetypes.guess_type(item["filename"])[0]
    file_type = "unknown"
    if data.startswith(b"MZ"):
        file_type = "PE/DOS executable"
    elif data.startswith(b"%PDF-"):
        file_type = "PDF"
    elif data.startswith(b"PK\x03\x04") or zipfile.is_zipfile(path):
        file_type = "ZIP archive"
    elif data.startswith(b"Rar!\x1a\x07"):
        file_type = "RAR archive"
    elif data.startswith(b"7z\xbc\xaf\x27\x1c"):
        file_type = "7-Zip archive"
    elif data.startswith(b"\x4c\x00\x00\x00\x01\x14\x02\x00"):
        file_type = "Windows shortcut (LNK)"
    elif data.startswith(OLE_CFB_MAGIC):
        file_type = "OLE compound document"
    elif data.startswith(b"\x7fELF"):
        file_type = "ELF executable"
    elif data.startswith(b"\x89PNG\r\n\x1a\n"):
        file_type = "PNG image"
    elif data.startswith(b"\xff\xd8\xff"):
        file_type = "JPEG image"
    elif data.startswith(b"{\\rtf"):
        file_type = "RTF document"
    elif extension in (".lnk",):
        file_type = "Windows shortcut (extension)"
    elif extension in (".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".hta", ".bat", ".cmd", ".wsf"):
        file_type = "script"
    elif extension:
        file_type = f"{extension.lstrip('.').upper()} (extension)"
    elif mime:
        file_type = mime
    strings, hits = _extract_strings_and_hits(data, keywords)
    lnk: dict[str, Any] = {"is_lnk": file_type.startswith("Windows shortcut"), "parsed": None, "error": None}
    if lnk["is_lnk"]:
        try:
            import LnkParse3  # type: ignore[import-not-found]

            with path.open("rb") as stream:
                lnk["parsed"] = LnkParse3.lnk_file(stream).get_json()
        except ImportError:
            lnk["error"] = "LnkParse3 is not installed"
            LOG.warning("LNK parsing unavailable for %s: install LnkParse3", item["filename"])
        except Exception as exc:
            lnk["error"] = str(exc)
            LOG.warning("LNK parsing failed for %s: %s", item["filename"], exc)
    pdf_tokens = [token.decode("ascii") for token in PDF_TOKENS if data.startswith(b"%PDF-") and token in data]
    office_odf = _office_container_inspection(path, extension, data, keywords)
    if office_odf["is_office_odf"] and office_odf.get("format"):
        file_type = office_odf["format"]
    LOG.debug("Detected file type: %s (%s)", file_type, item["filename"])
    archive: dict[str, Any] = {
        "is_zip": zipfile.is_zipfile(path),
        "members": item.get("zip_members", []),
        "inspection_status": item.get("_zip_inspection_status", "not_extracted"),
    }
    if archive["is_zip"] and not archive["members"]:
        try:
            with zipfile.ZipFile(path) as zf:
                archive["members"] = [{
                    "name": member.filename, "size": member.file_size,
                    "compressed_size": member.compress_size,
                    "encrypted": bool(member.flag_bits & 1),
                    "risky_extension": Path(member.filename).suffix.lower() in RISKY_EXTENSIONS,
                    "inspection_status": archive["inspection_status"],
                } for member in zf.infolist() if not member.is_dir()]
        except (OSError, zipfile.BadZipFile) as exc:
            archive["error"] = str(exc)
    pe_info: dict[str, Any] = {"is_pe": data.startswith(b"MZ"), "sections": [], "imports": [], "parse_error": None}
    if pe_info["is_pe"]:
        try:
            import pefile  # type: ignore[import-not-found]

            pe = pefile.PE(data=data, fast_load=True)
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
            pe_info["machine"] = hex(pe.FILE_HEADER.Machine)
            pe_info["timestamp"] = pe.FILE_HEADER.TimeDateStamp
            pe_info["sections"] = [{
                "name": section.Name.rstrip(b"\0").decode("ascii", errors="replace"),
                "virtual_size": section.Misc_VirtualSize, "raw_size": section.SizeOfRawData,
                "entropy": round(section.get_entropy(), 4),
            } for section in pe.sections]
            pe_info["imports"] = [
                entry.dll.decode("ascii", errors="replace") for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
            ]
            pe.close()
        except ImportError:
            pe_info["parse_error"] = "pefile is not installed"
            LOG.warning("PE parsing unavailable for %s: install pefile", item["filename"])
        except Exception as exc:
            pe_info["parse_error"] = str(exc)
            LOG.warning("PE parsing failed for %s: %s", item["filename"], exc)
    signature: dict[str, Any] = {"available": False, "status": "unavailable", "detail": None}
    if pe_info["is_pe"]:
        try:
            from signify.authenticode import AuthenticodeFile  # type: ignore[import-not-found]

            signature["available"] = True
            with path.open("rb") as stream:
                authenticode = AuthenticodeFile.from_stream(stream)
                result, error = authenticode.explain_verify()
                signature["status"] = getattr(result, "name", str(result))
                signature["detail"] = str(error) if error else None
        except ImportError:
            signature["detail"] = "signify is not installed"
            LOG.warning("Authenticode verification unavailable for %s: install signify", item["filename"])
        except Exception as exc:
            signature.update({"available": True, "status": "verification_error", "detail": str(exc)})
            LOG.warning("Authenticode verification failed for %s: %s", item["filename"], exc)
    counts = Counter(data)
    entropy = -sum((count / len(data)) * math.log2(count / len(data)) for count in counts.values()) if data else 0.0
    yara_hits: list[dict[str, Any]] = []
    for rule in yara_rules:
        try:
            for match in rule["compiled"].match(data=data, timeout=10):
                yara_hits.append({
                    "file": rule["path"], "rule": match.rule, "namespace": match.namespace,
                    "tags": list(match.tags), "meta": dict(match.meta),
                })
        except Exception as exc:
            LOG.error("YARA scan failed for %s using %s: %s", item["filename"], rule["path"], exc)
    return {
        **{
            key: value for key, value in item.items()
            if key not in {"staged_path", "_zip_inspection_status"}
        },
        "detected_file_type": file_type, "detected_mime_type": mime,
        "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
        "strings": strings, "string_count": len(strings),
        "keyword_hits": hits, "keyword_hit_count": len(hits),
        "lnk": lnk, "zip": archive, "pdf": {"is_pdf": data.startswith(b"%PDF-"), "active_tokens": pdf_tokens},
        "office_odf": office_odf,
        "pe": {**pe_info, "authenticode": signature},
        "entropy": {"shannon": round(entropy, 4), "high_entropy": entropy >= 7.0},
        "yara_matches": yara_hits,
        "local_static_trigger": bool(
            any(hit["category"] != "low_weight_context" for hit in hits)
            or pdf_tokens or yara_hits or lnk.get("parsed") or
            office_odf.get("active_content_present")
            or office_odf.get("suspicious_keyword_hit_count")
            or item.get("filename_analysis", {}).get("anomalies")
            or pe_info["parse_error"] not in (None, "", "pefile is not installed")
            or (
                signature.get("available")
                and str(signature.get("status", "")).casefold() in {
                    "invalid", "untrusted", "bad_signature",
                    "hash_mismatch", "expired", "failed",
                }
            )),
    }


def _vt_request(url: str, api_key: str, timeout: float = 12.0,
                data: bytes | None = None, content_type: str | None = None,
                max_attempts: int = MAX_NETWORK_ATTEMPTS) -> dict[str, Any]:
    headers = {"x-apikey": api_key, "accept": "application/json", "User-Agent": "phish-triage/1.0"}
    if content_type:
        headers["Content-Type"] = content_type
    for attempt in range(max_attempts):
        request = Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
        try:
            with urlopen(request, timeout=timeout) as response:
                response_data = json.loads(response.read(2_000_000))
                return {"status_code": response.status, "data": response_data, "attempts": attempt + 1}
        except HTTPError as exc:
            if (exc.code == 429 or exc.code >= 500) and attempt + 1 < max_attempts:
                delay = _retry_delay(attempt, exc.headers.get("Retry-After") if exc.headers else None)
                time.sleep(delay)
                continue
            try:
                detail = json.loads(exc.read(100_000))
            except (OSError, json.JSONDecodeError):
                detail = f"HTTP {exc.code}"
            return {"status_code": exc.code, "error": detail, "attempts": attempt + 1}
        except (URLError, TimeoutError, OSError) as exc:
            if data is not None:
                LOG.error("VirusTotal upload connection failed; not retrying to avoid duplicate submission")
                return {"error": str(exc), "attempts": attempt + 1}
            if attempt + 1 < max_attempts:
                delay = _retry_delay(attempt)
                time.sleep(delay)
                continue
            LOG.error("VirusTotal request exhausted retries: %s", exc)
            return {"error": str(exc), "attempts": attempt + 1}
        except json.JSONDecodeError as exc:
            return {"error": f"VirusTotal returned invalid JSON: {exc}", "attempts": attempt + 1}
    return {"error": "VirusTotal retry limit reached", "attempts": max_attempts}


def _vt_get(resource_type: str, value: str, api_key: str,
            max_attempts: int = MAX_NETWORK_ATTEMPTS) -> dict[str, Any]:
    encoded = quote(value, safe=":")
    return _vt_request(
        f"https://www.virustotal.com/api/v3/{resource_type}/{encoded}", api_key,
        max_attempts=max_attempts,
    )


def _vt_url_id(url: str) -> str:
    """Return VirusTotal's unpadded URL-safe base64 identifier for a URL."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _normalized_vt_url_key(url: str) -> str:
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        if not hostname:
            return url
        port = parsed.port
        scheme = parsed.scheme.casefold()
        host = hostname.encode("idna").decode("ascii").casefold().rstrip(".")
        if ":" in host:
            host = f"[{host}]"
        if port and not (
            (scheme == "http" and port == 80)
            or (scheme == "https" and port == 443)
        ):
            host = f"{host}:{port}"
        userinfo = parsed.netloc.rpartition("@")[0]
        netloc = f"{userinfo}@{host}" if userinfo else host
        return parsed._replace(
            scheme=scheme, netloc=netloc, fragment=""
        ).geturl()
    except (UnicodeError, ValueError):
        return url


def _vt_submit_url(
    url: str, api_key: str, max_attempts: int = MAX_NETWORK_ATTEMPTS,
) -> dict[str, Any]:
    """Submit one locally flagged URL; transport failures are not replayed."""
    payload = urlencode({"url": url}).encode("utf-8")
    return _vt_request(
        "https://www.virustotal.com/api/v3/urls",
        api_key,
        data=payload,
        content_type="application/x-www-form-urlencoded",
        max_attempts=max_attempts,
    )


def _vt_upload(path: str, api_key: str,
               max_attempts: int = MAX_NETWORK_ATTEMPTS) -> dict[str, Any]:
    boundary = "----PhishTriage" + os.urandom(12).hex()
    filename = Path(path).name
    data = Path(path).read_bytes()
    payload = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n"
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode() + data + f"\r\n--{boundary}--\r\n".encode()
    return _vt_request(
        "https://www.virustotal.com/api/v3/files", api_key, timeout=30,
        data=payload, content_type=f"multipart/form-data; boundary={boundary}",
        max_attempts=max_attempts,
    )


def _vt_analysis_summary(response: dict[str, Any]) -> dict[str, Any] | None:
    """Normalize VirusTotal file-report or analysis statistics for JSON and scoring."""
    payload = response.get("data")
    resource = payload.get("data") if isinstance(payload, dict) else None
    attributes = resource.get("attributes", {}) if isinstance(resource, dict) else {}
    if not isinstance(attributes, dict):
        return None
    stats = attributes.get("last_analysis_stats")
    stats_status = "reported"
    if not isinstance(stats, dict):
        stats = attributes.get("stats")
        stats_status = str(attributes.get("status") or "unknown")
    if not isinstance(stats, dict):
        return None

    normalized_stats: dict[str, int] = {}
    for category, count in stats.items():
        try:
            normalized_stats[str(category)] = max(0, int(count))
        except (TypeError, ValueError):
            continue
    malicious = normalized_stats.get("malicious", 0)
    suspicious = normalized_stats.get("suspicious", 0)
    results = attributes.get("last_analysis_results")
    if not isinstance(results, dict):
        results = attributes.get("results", {})
    detections = []
    if isinstance(results, dict):
        for engine, result in results.items():
            if not isinstance(result, dict):
                continue
            category = str(result.get("category", "")).casefold()
            if category in ("malicious", "suspicious"):
                detections.append({
                    "engine": str(result.get("engine_name") or engine),
                    "category": category,
                    "result": result.get("result"),
                })
    detections.sort(key=lambda item: (item["category"], item["engine"].casefold()))
    summary: dict[str, Any] = {
        "status": stats_status,
        "stats": normalized_stats,
        "malware_count": malicious,
        "malicious_count": malicious,
        "suspicious_count": suspicious,
        "undetected_count": normalized_stats.get("undetected", 0),
        "harmless_count": normalized_stats.get("harmless", 0),
        "total_engines": sum(normalized_stats.values()),
        "detections": detections[:20],
    }
    for field in ("meaningful_name", "type_description", "size", "reputation",
                  "last_analysis_date"):
        if field in attributes:
            summary[field] = attributes[field]
    tags = attributes.get("tags")
    if isinstance(tags, list):
        summary["tags"] = [str(tag) for tag in tags[:20]]
    return summary


def _vt_analysis_id(response: dict[str, Any]) -> str | None:
    payload = response.get("data")
    resource = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(resource, dict):
        return None
    analysis_id = resource.get("id")
    return analysis_id if isinstance(analysis_id, str) and analysis_id else None


def _vt_wait_for_analysis(
    analysis_id: str, api_key: str, quota: dict[str, int], max_calls: int,
    max_polls: int = VT_ANALYSIS_MAX_POLLS,
    poll_interval: float = VT_ANALYSIS_POLL_INTERVAL,
    max_attempts_per_poll: int = MAX_NETWORK_ATTEMPTS,
    batch_api_state: dict[str, Any] | None = None,
    batch_cache: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Poll a submitted analysis within the shared per-run API call quota."""
    last_summary: dict[str, Any] = {
        "analysis_id": analysis_id,
        "status": "pending",
        "poll_count": 0,
    }
    for poll in range(max_polls):
        remaining_calls = max_calls - quota["used_calls"]
        if remaining_calls <= 0:
            last_summary["status"] = "quota_exhausted"
            return last_summary
        _pace_batch_api(batch_api_state)
        response = _vt_get(
            "analyses", analysis_id, api_key,
            max_attempts=min(max_attempts_per_poll, remaining_calls),
        )
        attempts = min(response.get("attempts", 1), remaining_calls)
        quota["used_calls"] += attempts
        if batch_cache is not None:
            batch_cache["used_calls"] = quota["used_calls"]
        last_summary["poll_count"] = poll + 1
        status_code = response.get("status_code", 0)
        if response.get("error") or not 200 <= status_code < 300:
            last_summary["status"] = "lookup_error"
            last_summary["error"] = response.get("error", f"HTTP {status_code}")
            return last_summary

        payload = response.get("data", {})
        resource = payload.get("data", {}) if isinstance(payload, dict) else {}
        attributes = resource.get("attributes", {}) if isinstance(resource, dict) else {}
        api_status = attributes.get("status") if isinstance(attributes, dict) else None
        summary = _vt_analysis_summary(response)
        if summary:
            last_summary.update(summary)
        last_summary["analysis_id"] = analysis_id
        last_summary["status"] = str(api_status or "pending")
        last_summary["poll_count"] = poll + 1
        if api_status == "completed":
            return last_summary
        if poll + 1 < max_polls and quota["used_calls"] < max_calls:
            time.sleep(poll_interval)
    if last_summary["status"] not in ("completed", "lookup_error", "quota_exhausted"):
        last_summary["status"] = "poll_limit_reached"
    return last_summary


def run_virustotal_checks(iocs: dict[str, Any], analyses: list[dict[str, Any]],
                          runtime: dict[str, Any], max_calls: int = 20,
                          max_uploads: int = 3,
                          batch_cache: dict[str, Any] | None = None,
                          batch_api_state: dict[str, Any] | None = None) -> dict[str, Any]:
    """Look up file hashes, submit locally-flagged URLs, and gate file uploads."""
    mode = runtime.get("vt_mode", "skip")
    mode = {
        "lookup-only": "lookup-and-url-scan",
        "lookup-and-gated-upload": "lookup-url-scan-and-gated-upload",
    }.get(mode, mode)
    lookup_scope = "file_sha256"
    quota_note = "Per-run request cap; separate from VirusTotal account quotas."
    if mode == "skip" or not runtime.get("vt_api_key"):
        return {
            "mode": "skip", "lookup_scope": lookup_scope,
            "url_submission_policy": "disabled",
            "skipped_reason": "mode_disabled" if mode == "skip" else "missing_api_key",
            "lookups": [], "url_submissions": [], "uploads": [], "upload_skips": [],
            "quota": {
                "max_calls": max_calls, "used_calls": 0,
                "scope": "per_run_api_call_cap", "note": quota_note,
            },
        }
    url_submission_policy = (
        "only_locally_flagged_urls; submit_for_analysis; may_be_added_to_shared_dataset"
    )
    key = runtime["vt_api_key"]
    lookups: list[dict[str, Any]] = []
    file_cache = batch_cache.setdefault("files", {}) if batch_cache is not None else {}
    url_cache = batch_cache.setdefault("urls", {}) if batch_cache is not None else {}
    quota = {
        "max_calls": max_calls,
        "used_calls": int(batch_cache.get("used_calls", 0)) if batch_cache is not None else 0,
    }
    candidates: list[tuple[str, str, str | None]] = []
    for item in analyses:
        if item.get("sha256"):
            trigger_reason = (
                "local_static_match" if item.get("local_static_trigger")
                else "local_clean_fallback"
            )
            item["vt_trigger_reason"] = trigger_reason
            candidates.append((item["sha256"], trigger_reason, item.get("filename")))
    seen = set()
    for sha256, trigger_reason, filename in candidates:
        if sha256 in seen:
            continue
        seen.add(sha256)
        cached_file = file_cache.get(sha256, {})
        cached_lookup = cached_file.get("lookup") if isinstance(cached_file, dict) else None
        if isinstance(cached_lookup, dict):
            lookup = copy.deepcopy(cached_lookup)
            lookup["vt_trigger_reason"] = trigger_reason
            if filename:
                lookup["filename"] = filename
            lookups.append(lookup)
            continue
        if quota["used_calls"] >= max_calls:
            LOG.warning("VirusTotal lookup quota reached (%d); remaining file hashes skipped", max_calls)
            lookups.append({
                "resource_type": "files", "indicator": sha256, "sha256": sha256,
                "lookup_status": "skipped_quota",
                "vt_trigger_reason": trigger_reason, "filename": filename,
            })
            continue
        LOG.debug("VirusTotal SHA-256 lookup for %s", filename or sha256)
        remaining_calls = max_calls - quota["used_calls"]
        _pace_batch_api(batch_api_state)
        response = _vt_get(
            "files", sha256, key,
            max_attempts=min(MAX_NETWORK_ATTEMPTS, remaining_calls),
        )
        quota["used_calls"] += min(response.get("attempts", 1), remaining_calls)
        if batch_cache is not None:
            batch_cache["used_calls"] = quota["used_calls"]
        status_code = response.get("status_code", 0)
        lookup_status = (
            "found" if 200 <= status_code < 300
            else "not_found" if status_code == 404
            else "error"
        )
        if lookup_status == "not_found":
            LOG.debug("VirusTotal has no existing file report for SHA-256 %s", sha256)
        elif lookup_status == "error":
            LOG.warning("VirusTotal file hash lookup returned HTTP %s for %s",
                        status_code or "error", filename or sha256)
        lookup = {
            "resource_type": "files",
            "indicator": sha256,
            "sha256": sha256,
            "lookup_status": lookup_status,
            "analysis_summary": _vt_analysis_summary(response),
            **response,
            "vt_trigger_reason": trigger_reason,
        }
        if filename:
            lookup["filename"] = filename
        lookups.append(lookup)
        file_cache[sha256] = {"lookup": copy.deepcopy(lookup)}

    url_candidates: list[dict[str, Any]] = []
    seen_url_ids: set[str] = set()
    for inspection in iocs.get("url_inspections", []):
        url = inspection.get("url")
        hostname = inspection.get("ascii_hostname") or inspection.get("hostname")
        findings = [
            finding for finding in inspection.get("findings", [])
            if isinstance(finding, dict) and finding.get("code")
        ]
        if not isinstance(url, str) or not url or not hostname or not findings:
            continue
        url_id = _vt_url_id(url)
        if url_id in seen_url_ids:
            continue
        seen_url_ids.add(url_id)
        trigger_findings = [
            {"code": finding["code"], "detail": finding.get("detail")}
            for finding in findings
        ]
        url_candidates.append({
            "url": url, "hostname": hostname, "url_id": url_id,
            "cache_key": _normalized_vt_url_key(url),
            "trigger_findings": trigger_findings,
        })

    url_submissions: list[dict[str, Any]] = []
    pending_url_analyses: list[dict[str, Any]] = []
    submission_capacity = max(0, (max_calls - quota["used_calls"]) // 2)
    for candidate in url_candidates:
        url = candidate["url"]
        hostname = candidate["hostname"]
        cached_submission = url_cache.get(candidate["cache_key"])
        if isinstance(cached_submission, dict):
            submission = copy.deepcopy(cached_submission)
            submission["url"] = url
            submission["url_id"] = candidate["url_id"]
            submission["hostname"] = hostname
            submission["trigger_findings"] = candidate["trigger_findings"]
            url_submissions.append(submission)
            continue
        if submission_capacity <= 0:
            LOG.warning("Insufficient per-run quota to submit and poll flagged URL %s", hostname)
            url_submissions.append({
                "resource_type": "urls", "url": url, "url_id": candidate["url_id"],
                "hostname": hostname,
                "submitted": False, "submission_status": "skipped_quota",
                "vt_trigger_reason": "local_url_match",
                "trigger_findings": candidate["trigger_findings"],
            })
            continue
        finding_codes = ", ".join(sorted({
            str(item["code"]) for item in candidate["trigger_findings"]
        }))
        LOG.debug("Submitting locally-flagged URL to VirusTotal: %s (findings: %s)",
                 hostname, finding_codes)
        remaining_calls = max_calls - quota["used_calls"]
        _pace_batch_api(batch_api_state)
        response = _vt_submit_url(
            url, key, max_attempts=min(MAX_NETWORK_ATTEMPTS, remaining_calls)
        )
        quota["used_calls"] += min(response.get("attempts", 1), remaining_calls)
        if batch_cache is not None:
            batch_cache["used_calls"] = quota["used_calls"]
        status_code = response.get("status_code", 0)
        accepted = 200 <= status_code < 300
        submission = {
            "resource_type": "urls",
            "url": url,
            "hostname": hostname,
            "url_id": candidate["url_id"],
            "submitted": accepted,
            "submission_status": "accepted_for_analysis" if accepted else "failed",
            **response,
            "vt_trigger_reason": "local_url_match",
            "trigger_findings": candidate["trigger_findings"],
        }
        url_submissions.append(submission)
        submission_capacity -= 1
        if accepted:
            analysis_id = _vt_analysis_id(response)
            if analysis_id:
                submission["analysis_id"] = analysis_id
                pending_url_analyses.append(submission)
            else:
                submission["analysis_summary"] = {
                    "status": "analysis_id_missing",
                    "error": "VirusTotal accepted the URL but returned no analysis ID",
                }
        else:
            LOG.warning("VirusTotal URL submission failed for %s (HTTP %s)",
                        hostname, status_code or "error")

    if pending_url_analyses:
        remaining_calls = max_calls - quota["used_calls"]
        polls_per_url = min(
            VT_ANALYSIS_MAX_POLLS,
            remaining_calls // len(pending_url_analyses),
        )
        for submission in pending_url_analyses:
            if polls_per_url <= 0:
                submission["analysis_summary"] = {
                    "analysis_id": submission["analysis_id"],
                    "status": "quota_exhausted",
                    "poll_count": 0,
                }
            else:
                LOG.debug("Waiting for VirusTotal URL analysis: %s", submission["hostname"])
                submission["analysis_summary"] = _vt_wait_for_analysis(
                    submission["analysis_id"], key, quota, max_calls,
                    max_polls=polls_per_url, max_attempts_per_poll=1,
                    batch_api_state=batch_api_state,
                    batch_cache=batch_cache,
                )

    uploads = []
    upload_skips = []
    used_uploads = (
        int(batch_cache.get("used_uploads", 0)) if batch_cache is not None else 0
    )
    file_lookup_status = {
        result.get("sha256"): result.get("lookup_status")
        for result in lookups
        if result.get("resource_type") == "files" and result.get("sha256")
    }
    for item in analyses:
        if mode != "lookup-url-scan-and-gated-upload" or not runtime.get("allow_vt_upload"):
            break
        if not item.get("local_static_trigger"):
            continue
        if file_lookup_status.get(item.get("sha256")) == "found":
            upload_skips.append({
                "filename": item["filename"],
                "sha256": item.get("sha256"),
                "reason": "existing_vt_report_available",
            })
            LOG.debug("Skipping repeat VirusTotal upload; an existing report is available for %s",
                     item.get("filename"))
            continue
        cached_file = file_cache.get(item.get("sha256"), {})
        cached_upload = cached_file.get("upload") if isinstance(cached_file, dict) else None
        if isinstance(cached_upload, dict):
            upload = copy.deepcopy(cached_upload)
            upload["filename"] = item["filename"]
            uploads.append(upload)
            continue
        if used_uploads >= max_uploads:
            LOG.warning("VirusTotal upload quota reached (%d)", max_uploads)
            break
        staged_path = item.get("_staged_path")
        if not staged_path:
            LOG.error("Cannot upload %s: staged path is unavailable", item.get("filename"))
            continue
        if Path(staged_path).stat().st_size > 32_000_000:
            uploads.append({
                "filename": item["filename"], "sha256": item.get("sha256"),
                "uploaded": False, "reason": "file_exceeds_32MB_API_limit",
            })
            continue
        remaining_calls = max_calls - quota["used_calls"]
        if remaining_calls <= 0:
            uploads.append({
                "filename": item["filename"], "sha256": item.get("sha256"),
                "uploaded": False, "reason": "virustotal_call_quota_reached",
            })
            continue
        LOG.warning("Uploading locally-triggered attachment to VirusTotal: %s", item["filename"])
        used_uploads += 1
        if batch_cache is not None:
            batch_cache["used_uploads"] = used_uploads
        _pace_batch_api(batch_api_state)
        response = _vt_upload(
            staged_path, key,
            max_attempts=min(MAX_NETWORK_ATTEMPTS, remaining_calls),
        )
        quota["used_calls"] += min(response.get("attempts", 1), remaining_calls)
        if batch_cache is not None:
            batch_cache["used_calls"] = quota["used_calls"]
        status_code = response.get("status_code")
        upload = {
            "filename": item["filename"],
            "sha256": item.get("sha256"),
            "uploaded": isinstance(status_code, int) and 200 <= status_code < 300,
            "upload_status": (
                "accepted_for_analysis"
                if isinstance(status_code, int) and 200 <= status_code < 300
                else "failed"
            ),
            **response,
        }
        analysis_id = _vt_analysis_id(response) if upload["uploaded"] else None
        if analysis_id:
            upload["analysis_summary"] = _vt_wait_for_analysis(
                analysis_id, key, quota, max_calls,
                batch_api_state=batch_api_state,
                batch_cache=batch_cache,
            )
        elif upload["uploaded"]:
            upload["analysis_summary"] = {
                "status": "analysis_id_missing",
                "error": "VirusTotal accepted the upload but returned no analysis ID",
            }
        uploads.append(upload)
        file_cache.setdefault(item.get("sha256"), {})["upload"] = copy.deepcopy(upload)
    if batch_cache is not None:
        for submission in url_submissions:
            if submission.get("submission_status") in {
                "accepted_for_analysis", "failed",
            }:
                cache_key = _normalized_vt_url_key(str(submission.get("url", "")))
                if cache_key:
                    url_cache[cache_key] = copy.deepcopy(submission)
    return {
        "mode": mode,
        "lookup_scope": lookup_scope,
        "url_submission_policy": url_submission_policy,
        "lookups": lookups,
        "url_submissions": url_submissions,
        "uploads": uploads,
        "upload_skips": upload_skips,
        "quota": {
            "max_calls": max_calls, "used_calls": quota["used_calls"],
            "max_uploads": max_uploads, "used_uploads": used_uploads,
            "scope": "per_run_api_call_cap", "note": quota_note,
        },
    }


DEFAULT_WEIGHTS = {
    "spf_fail": 14, "dkim_fail": 12, "dmarc_fail": 16, "reply_to_mismatch": 9,
    "return_path_mismatch": 5, "display_name_domain_mismatch": 10,
    "sender_domain_invalid": 8, "external_link_with_identity_mismatch": 4,
    "dns_lure_corroboration": 5,
    "spf_auth_conflict": 6, "spf_dns_fail": 12, "public_ip_in_message": 0,
    "recent_domain": 8,
    "lure_topic": 3, "urgency_deadline": 3, "action_prompt": 3,
    "context_mismatch": 5, "lure_structure_combo": 3,
    "mixed_script_text": 8, "lure_social_engineering": 0,
    "risky_archive_member": 12, "encrypted_archive": 7, "suspicious_filename": 8,
    "keyword_hit": 2,
    "lnk_keyword_hit": 14, "script_lolbin_hit": 12,
    "url_punycode": 4, "url_mixed_scripts": 10, "url_confusable": 6,
    "url_identity_lookalike": 12, "url_ip_literal": 9, "url_userinfo": 8,
    "url_nonstandard_port": 5, "url_deep_subdomain": 2,
    "url_redirect_parameter": 4, "url_download_extension": 5,
    "url_suspicious_query": 3, "url_invalid": 3,
    "pdf_active_token": 8, "unsigned_pe": 12,
    "pe_parse_error": 5, "high_entropy": 5, "yara_hit": 25, "vt_malicious": 35,
    "office_macro_project": 18, "office_macro_enabled_extension": 2,
    "office_external_relationship": 6, "office_suspicious_keyword": 3,
    "office_active_content": 4,
    "from_received_mismatch": 0, "vt_suspicious": 16,
    "vt_url_malicious": 7, "vt_url_suspicious": 4,
}


def _vt_analysis_stat_count(result: dict[str, Any], category: str) -> int:
    summary = result.get("analysis_summary")
    if isinstance(summary, dict) and summary.get("status") in ("reported", "completed"):
        summary_keys = ("malicious_count", "malware_count") if category == "malicious" else (
            "suspicious_count",
        )
        for key in summary_keys:
            if key in summary:
                try:
                    return max(0, int(summary[key] or 0))
                except (TypeError, ValueError):
                    return 0
    response = result.get("data")
    if not isinstance(response, dict):
        return 0
    api_data = response.get("data")
    if not isinstance(api_data, dict):
        return 0
    attributes = api_data.get("attributes", {})
    if not isinstance(attributes, dict):
        return 0
    stats = attributes.get("last_analysis_stats")
    if not isinstance(stats, dict):
        stats = attributes.get("stats")
    if not isinstance(stats, dict):
        return 0
    try:
        return max(0, int(stats.get(category, 0) or 0))
    except (TypeError, ValueError):
        return 0


def _vt_malicious_count(result: dict[str, Any]) -> int:
    return _vt_analysis_stat_count(result, "malicious")


def _vt_suspicious_count(result: dict[str, Any]) -> int:
    return _vt_analysis_stat_count(result, "suspicious")


def classify_risk_band(score: int) -> str:
    """Map a 0-100 score to the defined low, suspicious, and high-risk bands."""
    if not 0 <= score <= 100:
        raise ValueError("Risk score must be between 0 and 100")
    if score <= 5:
        return "low risk"
    if score <= 34:
        return "suspicious"
    return "high-risk phishing"


def compute_weighted_score(headers: dict[str, Any], iocs: dict[str, Any],
                           analyses: list[dict[str, Any]], vt_results: dict[str, Any],
                           weights: dict[str, int] | None = None) -> dict[str, Any]:
    """Score findings, limiting verdict strength unless independent evidence corroborates."""
    w = {**DEFAULT_WEIGHTS, **(weights or {})}
    evidence: list[dict[str, Any]] = []
    signal_groups = {
        "spf_fail": "auth", "dkim_fail": "auth", "dmarc_fail": "auth",
        "spf_auth_conflict": "auth", "spf_dns_fail": "auth",
        "from_received_mismatch": "auth",
        "reply_to_mismatch": "identity", "return_path_mismatch": "identity",
        "display_name_domain_mismatch": "identity", "sender_domain_invalid": "identity",
        "dns_lure_corroboration": "url_infra",
        "public_ip_in_message": "url_infra",
        "external_link_with_identity_mismatch": "url_infra",
        "url_punycode": "url_infra", "url_mixed_scripts": "url_infra",
        "url_confusable": "url_infra", "url_identity_lookalike": "url_infra",
        "url_ip_literal": "url_infra", "url_userinfo": "url_infra",
        "url_nonstandard_port": "url_infra", "url_deep_subdomain": "url_infra",
        "url_redirect_parameter": "url_infra", "url_download_extension": "url_infra",
        "url_suspicious_query": "url_infra", "url_invalid": "url_infra",
        "risky_archive_member": "attachment", "encrypted_archive": "attachment",
        "suspicious_filename": "attachment", "keyword_hit": "attachment",
        "lnk_keyword_hit": "attachment", "script_lolbin_hit": "attachment",
        "pdf_active_token": "attachment", "unsigned_pe": "attachment",
        "pe_parse_error": "attachment", "high_entropy": "attachment",
        "yara_hit": "attachment", "office_macro_project": "attachment",
        "office_macro_enabled_extension": "attachment",
        "office_external_relationship": "attachment",
        "office_suspicious_keyword": "attachment",
        "office_active_content": "attachment",
        "recent_domain": "reputation", "vt_malicious": "reputation",
        "vt_suspicious": "reputation", "vt_url_malicious": "reputation",
        "vt_url_suspicious": "reputation",
        "lure_social_engineering": "lure",
    }

    def add(key: str, reason: str, detail: Any = None, points: int | None = None) -> None:
        record = {"rule": key, "points": w.get(key, 0) if points is None else points,
                  "reason": reason, "evidence": detail}
        if key in signal_groups:
            record["signal_group"] = signal_groups[key]
        evidence.append(record)

    auth = headers.get("authentication_results", {})
    auth_all_pass = all(
        any(item.get("result") == "pass" for item in auth.get(method, []))
        and not any(
            item.get("result") in {"fail", "softfail", "permerror", "temperror"}
            for item in auth.get(method, [])
        )
        for method in ("spf", "dkim", "dmarc")
    )
    for method in ("spf", "dkim", "dmarc"):
        failures = [item for item in auth.get(method, []) if item.get("result") in ("fail", "softfail", "permerror")]
        if failures:
            add(f"{method}_fail", f"{method.upper()} failure in Authentication-Results", failures)
    spf = headers.get("spf_dns_evaluation", {})
    live_spf_status = spf.get("status")
    live_spf_inconclusive = live_spf_status in {
        "temperror", "temporary_error", "timeout", "lookup_error",
        "inconclusive", "permerror", "unavailable", "not_evaluated",
    }
    if (
        not auth_all_pass
        and not live_spf_inconclusive
        and live_spf_status in ("fail", "softfail", "permerror")
    ):
        add("spf_dns_fail", f"DNS SPF evaluation returned {spf['status']}", spf)
    header_alignment = headers.get("header_alignment", {})
    lure_analysis = iocs.get("lure_social_engineering")
    display_name = str(header_alignment.get("display_name") or "")
    display_name_mixed_script = any(
        len({
            _unicode_script(character)
            for character in token
            if _unicode_script(character) not in {"COMMON", "OTHER"}
        }) > 1
        for token in re.findall(r"\w+", display_name, flags=re.UNICODE)
    )
    message_records = headers.get("messages", [])
    primary_header_map = (
        message_records[0].get("all_headers", {})
        if message_records and isinstance(message_records[0], dict) else {}
    )
    list_header_present = any(
        key.casefold() in {"list-unsubscribe", "list-id"} and bool(values)
        for key, values in primary_header_map.items()
    )
    sender_route_domains = [
        _domain_from_email(value)
        for name, values in primary_header_map.items()
        if name.casefold() == "sender"
        for value in (values if isinstance(values, list) else [values])
    ]
    sender_route_domains.append(header_alignment.get("return_path_domain"))
    from_domain = header_alignment.get("from_domain")
    missing_from_domain_display_name = bool(
        not from_domain and display_name.strip()
    )
    newsletter_route_mismatch = bool(
        list_header_present
        and from_domain
        and any(
            route_domain
            and not _organizationally_aligned(from_domain, route_domain)
            for route_domain in sender_route_domains
        )
    )
    auth_failure_observed = any(
        item.get("result") in {"fail", "softfail", "permerror"}
        for method in ("spf", "dkim", "dmarc")
        for item in auth.get(method, [])
    )
    url_lookalike_present = any(
        finding.get("code") in {
            "identity_lookalike_host", "punycode_domain",
            "mixed_script_hostname", "confusable_characters",
        }
        for inspection in iocs.get("url_inspections", [])
        for finding in inspection.get("findings", [])
    )
    newsletter_routing_exemption = bool(
        newsletter_route_mismatch
        and not auth_failure_observed
        and not (isinstance(lure_analysis, dict) and lure_analysis.get("triggered"))
        and not url_lookalike_present
        and not display_name_mixed_script
    )
    mismatches = headers.get("header_domain_mismatches", [])
    return_path_spf_txt_verified = bool(
        headers.get("return_path_spf_txt_verified")
    )
    for mismatch in mismatches:
        key = "reply_to_mismatch" if mismatch["field"] == "Reply-To" else "return_path_mismatch"
        if key == "return_path_mismatch" and (
            not missing_from_domain_display_name
            and (
                live_spf_inconclusive
                or newsletter_routing_exemption
                or (
                    return_path_spf_txt_verified
                    and _header_spf_dkim_pass(auth)
                )
            )
        ):
            continue
        add(key, f"{mismatch['field']} domain differs from From", mismatch)
    authenticated_sender = _authentication_is_aligned(auth, header_alignment)
    if (
        not auth_all_pass
        and not live_spf_inconclusive
        and headers.get("authentication_alignment", {}).get("live_spf_comparison") == "conflict"
    ):
        add(
            "spf_auth_conflict",
            "Authentication-Results SPF conflicts with the bounded live DNS SPF evaluation",
            headers.get("authentication_alignment"),
        )
    display_identity_mismatch = bool(
        header_alignment.get("suspicious_display_name_domain_discrepancy")
        and not newsletter_routing_exemption
    )
    if display_identity_mismatch and (
        not authenticated_sender or display_name_mixed_script
    ):
        add(
            "display_name_domain_mismatch",
            "Display name identity does not align with the sender domain",
            {
                "display_name": display_name,
                "sender_domain": header_alignment.get("from_domain"),
                "mismatched_tokens": header_alignment.get(
                    "display_name_brand_domain_mismatches"
                ),
                "mixed_script_display": display_name_mixed_script,
            },
        )
    sender_domain = str(header_alignment.get("from_domain") or "").casefold().rstrip(".")
    sender_labels = sender_domain.split(".") if sender_domain else []
    organizational_sender_domain = _organizational_domain(sender_domain) or sender_domain
    numeric_label = organizational_sender_domain.split(".")[0]
    valid_label_pattern = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
    invalid_domain_shape = (
        len(sender_labels) < 2
        or len(sender_domain) > 253
        or any(
            not valid_label_pattern.fullmatch(label) or len(label) > 63
            for label in sender_labels
        )
        or not re.fullmatch(r"(?:[a-z]{2,}|xn--[a-z0-9-]+)", sender_labels[-1])
    ) if sender_labels else False
    suspicious_numeric_suffix = bool(re.search(r"\d{4,}$", numeric_label))
    sender_domain_intelligence = next(
        (
            item for item in iocs.get("domain_intelligence", [])
            if str(item.get("domain", "")).casefold().rstrip(".") == sender_domain
        ),
        {},
    )
    sender_dns = sender_domain_intelligence.get("dns", {})
    sender_dns_status = (
        sender_domain_intelligence.get("lookup_status", {}).get("dns", {})
    )
    address_kinds = ("A", "AAAA", "MX")
    definitive_dns_statuses = {
        "nxdomain", "no_records", "records_found", "fallback_records_found",
    }
    no_sender_dns_records = bool(sender_dns_status) and all(
        sender_dns_status.get(kind, {}).get("status") in definitive_dns_statuses
        and not sender_dns.get(kind)
        for kind in address_kinds
    )
    sender_domain_unresolvable = bool(
        no_sender_dns_records
        and (
            any(
                sender_dns_status.get(kind, {}).get("status") == "nxdomain"
                for kind in address_kinds
            )
            or display_identity_mismatch
        )
    )
    if (
        sender_domain
        and (
            invalid_domain_shape or suspicious_numeric_suffix
            or sender_domain_unresolvable
        )
    ):
        add(
            "sender_domain_invalid",
            "Sender domain has an invalid shape, suspicious numeric suffix, or corroborated DNS failure",
            {
                "sender_domain": sender_domain,
                "invalid_domain_shape": invalid_domain_shape,
                "suspicious_numeric_suffix": suspicious_numeric_suffix,
                "no_address_or_mail_records": no_sender_dns_records,
                "display_identity_mismatch": display_identity_mismatch,
            },
        )
    if isinstance(lure_analysis, dict) and lure_analysis.get("triggered"):
        group_points = min(18, max(0, int(lure_analysis.get("group_points", 0) or 0)))
        lure_sub_rules = [
            item for item in lure_analysis.get("triggered_sub_rules", [])
            if isinstance(item, dict)
        ]
        lure_rule_names = {
            str(item.get("rule", "")) for item in lure_sub_rules
        }
        high_value_claim = any(
            item.get("rule") == "lure_topic" and item.get("points", 0) >= 5
            for item in lure_sub_rules
        )
        strong_authenticated_lure = bool(
            high_value_claim
            or (
                "wallet_security_lure" in lure_rule_names
                and lure_rule_names.intersection({
                    "wallet_fund_transfer_lure", "external_chat_support_lure",
                    "account_security_lure", "urgency_deadline", "action_prompt",
                })
            )
            or "account_security_lure" in lure_rule_names
            or {
                "wallet_fund_transfer_lure",
                "external_chat_support_lure",
            }.issubset(lure_rule_names)
        )
        authenticated_aligned_sender = (
            authenticated_sender
            and not any(
                item.get("field") == "Reply-To"
                for item in mismatches
            )
            and not display_name_mixed_script
        )
        if authenticated_aligned_sender and not strong_authenticated_lure:
            group_points = min(group_points, 2)
        if group_points > 0:
            add(
                "lure_social_engineering",
                "Social-engineering lure indicators were detected and co-occurrence was capped as one evidence group",
                {
                    "triggered_sub_rules": lure_analysis.get("triggered_sub_rules", []),
                    "combo_rules": lure_analysis.get("combo_rules", []),
                    "sub_rule_points": lure_analysis.get("sub_rule_points", 0),
                    "combo_points": lure_analysis.get("combo_points", 0),
                    "group_points": group_points,
                },
                points=group_points,
            )
    if iocs.get("ips"):
        public = [item for item in iocs["ips"] if item["scope"] == "public"]
        if public:
            add(
                "public_ip_in_message",
                "Public IP address appears in message; informational only",
                public,
                points=0,
            )
    url_code_weights = {
        "punycode_domain": ("url_punycode", "URL host contains Punycode labels"),
        "mixed_script_hostname": ("url_mixed_scripts", "URL hostname mixes writing systems"),
        "confusable_characters": ("url_confusable", "URL hostname contains confusable characters"),
        "identity_lookalike_host": ("url_identity_lookalike", "URL host resembles an identity claimed by the display name"),
        "ip_literal_url": ("url_ip_literal", "URL uses an IP literal as its host"),
        "userinfo_host_trick": ("url_userinfo", "URL authority uses userinfo before the host"),
        "non_standard_port": ("url_nonstandard_port", "URL uses a non-standard port"),
        "deep_subdomain": ("url_deep_subdomain", "URL has an unusually deep subdomain"),
        "redirect_query_parameter": ("url_redirect_parameter", "URL has a redirect-style query parameter"),
        "suspicious_query_pattern": ("url_suspicious_query", "URL query has suspicious encoding or payload patterns"),
        "downloadable_file_extension": ("url_download_extension", "URL path ends in a risky download extension"),
        "invalid_port": ("url_invalid", "URL has an invalid port"),
        "invalid_url": ("url_invalid", "URL could not be structurally parsed"),
    }
    url_code_counts: Counter[str] = Counter()
    seen_identity_lookalike_domains: set[str] = set()
    for inspection in iocs.get("url_inspections", []):
        for finding in inspection.get("findings", []):
            mapped = url_code_weights.get(finding.get("code"))
            if not mapped:
                continue
            weight_key, reason = mapped
            if weight_key == "url_identity_lookalike":
                host = str(inspection.get("ascii_hostname") or "")
                registrable_domain = _organizational_domain(host) or host
                registrable_domain = registrable_domain.casefold().rstrip(".")
                if registrable_domain in seen_identity_lookalike_domains:
                    continue
                if registrable_domain:
                    seen_identity_lookalike_domains.add(registrable_domain)
            max_findings = 1 if weight_key == "url_suspicious_query" else 3
            if url_code_counts[weight_key] >= max_findings:
                continue
            url_code_counts[weight_key] += 1
            points = w[weight_key]
            if finding.get("code") == "ip_literal_url":
                scope = (finding.get("detail") or {}).get("scope")
                if scope != "public":
                    points = min(points, 1)
            if auth_all_pass and return_path_spf_txt_verified and weight_key in {
                "url_deep_subdomain", "url_suspicious_query",
                "url_redirect_parameter",
            }:
                points = min(points, 1)
            add(weight_key, reason, {"url": inspection.get("url"), "finding": finding},
                points=points)
    lure_rule_names = {
        str(item.get("rule", ""))
        for item in (lure_analysis or {}).get("triggered_sub_rules", [])
        if isinstance(item, dict)
    } if isinstance(lure_analysis, dict) else set()
    strong_lure_for_dns = bool(
        isinstance(lure_analysis, dict)
        and lure_analysis.get("triggered")
        and (
            "mixed_script_text" in lure_rule_names
            or "context_mismatch" in lure_rule_names
            or any(
                item.get("rule") == "lure_topic" and item.get("points", 0) >= 5
                for item in lure_analysis.get("triggered_sub_rules", [])
                if isinstance(item, dict)
            )
            or lure_rule_names.intersection({
                "wallet_security_lure", "wallet_fund_transfer_lure",
                "external_chat_support_lure", "account_security_lure",
            })
        )
    )
    existing_phishing_indicators = any(
        item.get("points", 0) > 0
        and item.get("signal_group") in {"auth", "identity", "url_infra"}
        for item in evidence
    )
    if strong_lure_for_dns or existing_phishing_indicators:
        sender_domain_root = _organizational_domain(sender_domain) or sender_domain
        target_domain_roots = set()
        for inspection in iocs.get("url_inspections", []):
            context = inspection.get("content_context", {})
            host = str(inspection.get("ascii_hostname") or "").casefold().rstrip(".")
            if not host or context.get("embedded_asset"):
                continue
            if host == sender_domain or _organizational_domain(host) == sender_domain_root:
                continue
            target_domain_roots.add(_organizational_domain(host) or host)
        relevant_domain_roots = target_domain_roots | (
            {sender_domain_root} if sender_domain_root else set()
        )
        seen_dns_failure_domains: set[str] = set()
        for domain in iocs.get("domain_intelligence", []):
            domain_name = str(domain.get("domain", "")).casefold().rstrip(".")
            domain_root = _organizational_domain(domain_name) or domain_name
            if (
                not domain_name
                or domain_root not in relevant_domain_roots
                or domain_root in seen_dns_failure_domains
            ):
                continue
            statuses = (
                domain.get("lookup_status", {}).get("dns", {})
            )
            dns_statuses = [
                statuses.get(kind, {})
                for kind in ("A", "AAAA", "MX")
                if isinstance(statuses.get(kind, {}), dict)
            ]
            status_names = {
                str(status.get("status", "")).casefold()
                for status in dns_statuses
            }
            successful_dns = status_names.intersection({
                "records_found", "fallback_records_found", "no_records",
            })
            servfail_observed = any(
                "servfail" in " ".join((
                    str(status.get("status", "")),
                    str(status.get("error", "")),
                    str(status.get("system_error", "")),
                )).casefold()
                for status in dns_statuses
            )
            if not (
                "nxdomain" in status_names
                or (servfail_observed and not successful_dns)
            ):
                continue
            seen_dns_failure_domains.add(domain_root)
            add(
                "dns_lure_corroboration",
                "Confirmed unresolved or SERVFAIL DNS for a sender or target domain corroborates phishing indicators",
                {
                    "domain": domain_name,
                    "dns_statuses": dns_statuses,
                },
            )
            if len(seen_dns_failure_domains) >= 3:
                break
    auth_failure_present = any(
        item.get("signal_group") == "auth" and item.get("points", 0) > 0
        for item in evidence
    )
    identity_mismatch_present = any(
        item.get("signal_group") == "identity" and item.get("points", 0) > 0
        for item in evidence
    )
    if auth_failure_present or identity_mismatch_present:
        paired_external_hosts: set[str] = set()
        for inspection in iocs.get("url_inspections", []):
            context = inspection.get("content_context", {})
            host = str(inspection.get("ascii_hostname") or "").casefold()
            if (
                inspection.get("sender_domain_alignment", {}).get("status") != "external"
                or context.get("embedded_asset")
                or not host
                or host in paired_external_hosts
            ):
                continue
            paired_external_hosts.add(host)
            add(
                "external_link_with_identity_mismatch",
                "External destination co-occurs with sender identity mismatch or authentication failure",
                {
                    "url": inspection.get("url"),
                    "host": host,
                    "authentication_failure": auth_failure_present,
                    "identity_mismatch": identity_mismatch_present,
                },
            )
            if len(paired_external_hosts) >= 3:
                break
    domain_intelligence = iocs.get("domain_intelligence", [])
    known_domains = {
        str(item.get("domain", "")).casefold().rstrip(".")
        for item in domain_intelligence if item.get("domain")
    }
    for domain in domain_intelligence:
        domain_name = str(domain.get("domain", "")).casefold().rstrip(".")
        if any(
            domain_name != parent and domain_name.endswith("." + parent)
            for parent in known_domains
        ):
            continue
        dates = (domain.get("registration") or {}).get("created")
        if dates:
            try:
                created = datetime.fromisoformat(dates.replace("Z", "+00:00"))
                age_days = (datetime.now(timezone.utc) - created.astimezone(timezone.utc)).days
                if 0 <= age_days < 30:
                    add("recent_domain", "Domain registered within the last 30 days",
                        {"domain": domain["domain"], "age_days": age_days})
            except (ValueError, TypeError):
                pass
    yara_points_remaining = 5
    encrypted_archive_keys: set[str] = set()
    for item in analyses:
        filename_anomalies = item.get("filename_analysis", {}).get("anomalies", [])
        if filename_anomalies:
            add(
                "suspicious_filename",
                f"Suspicious filename structure in {item['filename']}",
                {
                    "original_name": item.get("original_filename", item["filename"]),
                    "anomalies": filename_anomalies,
                    "apparent_document_extensions": item.get("filename_analysis", {}).get(
                        "apparent_document_extensions", []
                    ),
                    "final_extension": item.get("filename_analysis", {}).get("final_extension"),
                },
            )
        risky = [member for member in item.get("zip", {}).get("members", []) if member.get("risky_extension")]
        if risky:
            add("risky_archive_member", f"Archive contains risky file(s): {item['filename']}", risky)
        encrypted_archive_ids = set()
        if any(member.get("encrypted") for member in item.get("zip", {}).get("members", [])):
            encrypted_archive_ids.add(str(item.get("_archive_key") or item["filename"]))
        if item.get("encrypted"):
            encrypted_archive_ids.add(str(
                item.get("_encrypted_archive_key") or item.get("from_zip") or item["filename"]
            ))
        for archive_id in encrypted_archive_ids - encrypted_archive_keys:
            encrypted_archive_keys.add(archive_id)
            add("encrypted_archive", f"Encrypted archive member: {item['filename']}")
        keyword_hits = item.get("keyword_hits", [])
        if keyword_hits:
            high_signal_hits = [hit for hit in keyword_hits if hit.get("category") == "high_signal"]
            if high_signal_hits:
                unique_high_signal_keywords = sorted({
                    str(hit.get("keyword", "")).casefold() for hit in high_signal_hits
                    if hit.get("keyword")
                })
                is_script = Path(item.get("filename", "")).suffix.lower() in {
                    ".bat", ".cmd", ".hta", ".js", ".jse", ".ps1", ".psm1", ".vbe",
                    ".vbs", ".wsf", ".wsh",
                }
                key = "lnk_keyword_hit" if item.get("lnk", {}).get("is_lnk") else (
                    "script_lolbin_hit" if is_script else "keyword_hit"
                )
                add(key, f"High-signal execution or obfuscation indicators in {item['filename']}",
                    unique_high_signal_keywords[:50],
                    min(w[key] * (1 if key == "lnk_keyword_hit" else min(len(unique_high_signal_keywords), 2)), 24))
            other_hits = [hit for hit in keyword_hits if hit.get("category") == "indicator"]
            if other_hits:
                unique_indicator_keywords = sorted({
                    str(hit.get("keyword", "")).casefold() for hit in other_hits
                    if hit.get("keyword")
                })
                add("keyword_hit", f"Other configured keyword indicators in {item['filename']}",
                    unique_indicator_keywords[:50],
                    min(w["keyword_hit"] * min(len(unique_indicator_keywords), 3), 6))
        office = item.get("office_odf", {})
        if office.get("macro_project_present"):
            add(
                "office_macro_project",
                f"Office/ODF container contains a VBA project: {item['filename']}",
                {
                    "entries": office.get("vba_project_entries", []),
                    "macro_enabled_extension": office.get("macro_enabled_extension", False),
                },
            )
        elif office.get("macro_enabled_extension"):
            add(
                "office_macro_enabled_extension",
                f"Macro-enabled Office extension detected: {item['filename']}",
                {"extension": Path(item.get("filename", "")).suffix.casefold()},
            )
        external_relationship_count = int(office.get("external_target_count", 0) or 0)
        if external_relationship_count:
            add(
                "office_external_relationship",
                f"Office/ODF container has external relationship targets: {item['filename']}",
                {
                    "count": external_relationship_count,
                    "relationships": office.get("external_relationships", [])[:20],
                    "xlink_hrefs": office.get("xlink_hrefs", [])[:20],
                },
                points=min(w["office_external_relationship"] * external_relationship_count, 18),
            )
        office_keyword_hits = office.get("suspicious_keyword_hits", [])
        if office_keyword_hits:
            high_signal_office_hits = [
                hit for hit in office_keyword_hits if hit.get("category") == "high_signal"
            ]
            selected_office_hits = high_signal_office_hits or office_keyword_hits
            unique_office_keywords = sorted({
                str(hit.get("keyword", "")).casefold() for hit in selected_office_hits
                if hit.get("keyword")
            })
            if unique_office_keywords:
                add(
                    "office_suspicious_keyword",
                    f"Suspicious keywords in Office/ODF content: {item['filename']}",
                    unique_office_keywords[:50],
                    points=min(
                        w["office_suspicious_keyword"] * min(len(unique_office_keywords), 3),
                        9,
                    ) if high_signal_office_hits else min(len(unique_office_keywords), 3),
                )
        if office.get("active_content_present") and not (
            office.get("macro_project_present") or office.get("macro_enabled_extension")
            or external_relationship_count or office_keyword_hits
        ):
            add(
                "office_active_content",
                f"Office/ODF active content detected: {item['filename']}",
                {"format": office.get("format")},
            )
        if item.get("pdf", {}).get("active_tokens"):
            add("pdf_active_token", f"PDF active tokens in {item['filename']}", item["pdf"]["active_tokens"])
        if item.get("pe", {}).get("is_pe"):
            sig = item["pe"].get("authenticode", {})
            signature_status = str(sig.get("status", "")).casefold()
            negative_signature_statuses = {
                "not_signed", "invalid", "untrusted", "bad_signature", "hash_mismatch",
                "expired", "failed",
            }
            if sig.get("available") and signature_status in negative_signature_statuses:
                add("unsigned_pe", f"PE signature is unverified or invalid: {item['filename']}",
                    {"signature": sig.get("status"), "detail": sig.get("detail")})
            if item["pe"].get("parse_error") not in (None, "", "pefile is not installed"):
                add("pe_parse_error", f"PE parsing failed: {item['filename']}", item["pe"]["parse_error"])
        if item.get("entropy", {}).get("high_entropy"):
            add("high_entropy", f"High entropy artifact: {item['filename']}",
                item["entropy"].get("shannon"))
        if item.get("yara_matches") and yara_points_remaining:
            yara_points = min(
                max(0, w["yara_hit"]) * len(item["yara_matches"]),
                yara_points_remaining,
            )
            if yara_points:
                add("yara_hit", f"YARA match in {item['filename']}",
                    [match.get("rule") for match in item["yara_matches"]],
                    points=yara_points)
                yara_points_remaining -= yara_points
    vt_file_findings: dict[str, dict[str, Any]] = {}
    for collection in ("lookups", "uploads"):
        for result in vt_results.get(collection, []):
            if collection == "lookups" and result.get("resource_type") != "files":
                continue
            sha256 = result.get("sha256") or result.get("indicator")
            if not sha256:
                continue
            finding = vt_file_findings.setdefault(str(sha256), {
                "sha256": str(sha256),
                "filename": result.get("filename"),
                "malicious_engines": 0,
                "suspicious_engines": 0,
                "sources": [],
            })
            finding["malicious_engines"] = max(
                finding["malicious_engines"], _vt_malicious_count(result)
            )
            finding["suspicious_engines"] = max(
                finding["suspicious_engines"], _vt_suspicious_count(result)
            )
            if collection not in finding["sources"]:
                finding["sources"].append(collection)
    for finding in vt_file_findings.values():
        if finding["malicious_engines"]:
            add(
                "vt_malicious",
                "VirusTotal reports malicious detections for the file hash",
                finding,
                min(w["vt_malicious"] * min(finding["malicious_engines"], 2), 60),
            )
        if finding["suspicious_engines"]:
            add(
                "vt_suspicious",
                "VirusTotal reports suspicious detections for the file hash",
                finding,
                min(w["vt_suspicious"] * min(finding["suspicious_engines"], 2), 32),
            )
    vt_url_findings: dict[str, dict[str, Any]] = {}
    for result in vt_results.get("url_submissions", []):
        url = result.get("url") or result.get("indicator")
        if not url:
            continue
        finding = vt_url_findings.setdefault(str(url), {
            "url": str(url),
            "malicious_engines": 0,
            "suspicious_engines": 0,
            "vt_trigger_reason": result.get("vt_trigger_reason"),
            "trigger_findings": result.get("trigger_findings", []),
        })
        finding["malicious_engines"] = max(
            finding["malicious_engines"], _vt_malicious_count(result)
        )
        finding["suspicious_engines"] = max(
            finding["suspicious_engines"], _vt_suspicious_count(result)
        )
    for finding in vt_url_findings.values():
        if finding["malicious_engines"]:
            add(
                "vt_url_malicious",
                "VirusTotal reports malicious detections for a locally-flagged URL",
                finding,
                min(w["vt_url_malicious"] * min(finding["malicious_engines"], 3), 21),
            )
        if finding["suspicious_engines"]:
            add(
                "vt_url_suspicious",
                "VirusTotal reports suspicious detections for a locally-flagged URL",
                finding,
                min(w["vt_url_suspicious"] * min(finding["suspicious_engines"], 3), 12),
            )
    raw_total = sum(item["points"] for item in evidence)
    corroborating_groups = {
        str(item["signal_group"])
        for item in evidence
        if item["points"] > 0 and item.get("signal_group")
    }
    independent_indicators = {
        str(item["rule"])
        for item in evidence
        if item["points"] > 0 and item.get("signal_group")
    }
    high_severity_rules = {
        "url_userinfo", "url_mixed_scripts", "url_confusable",
        "url_identity_lookalike", "risky_archive_member",
        "office_macro_project", "yara_hit", "vt_malicious",
        "vt_url_malicious",
    }
    high_severity_indicators = {
        str(item["rule"])
        for item in evidence
        if item["points"] > 0 and item["rule"] in high_severity_rules
    }
    if any(
        item.get("rule") == "display_name_domain_mismatch"
        and isinstance(item.get("evidence"), dict)
        and item["evidence"].get("mixed_script_display")
        for item in evidence
    ):
        high_severity_indicators.add("mixed_script_display_name")
    if any(
        item.get("rule") == "lure_social_engineering"
        and isinstance(item.get("evidence"), dict)
        and any(
            subrule.get("rule") == "mixed_script_text"
            for subrule in item["evidence"].get("triggered_sub_rules", [])
        )
        for item in evidence
    ):
        high_severity_indicators.add("mixed_script_text")
    if (
        corroborating_groups.intersection({"auth"})
        and corroborating_groups.intersection({"identity"})
        and any(item["rule"] in {"dkim_fail", "dmarc_fail"} for item in evidence)
    ):
        high_severity_indicators.add("authentication_identity_conflict")
    if len(corroborating_groups) >= 3:
        score_cap = 100
        cap_reason = "Corroborated across three or more evidence categories"
    elif len(corroborating_groups) == 2 and high_severity_indicators:
        score_cap = 100
        cap_reason = "High-severity evidence lifts the two-category cap"
    elif len(corroborating_groups) == 2:
        score_cap = 34
        cap_reason = "Two evidence categories; capped below high risk without a high-severity indicator"
    elif len(corroborating_groups) == 1 and high_severity_indicators:
        score_cap = 100
        cap_reason = "High-severity evidence lifts the single-category cap"
    else:
        score_cap = 5
        cap_reason = "One or no evidence categories without a high-severity indicator"
    score = min(100, max(0, min(raw_total, score_cap)))
    if score < raw_total:
        evidence.append({
            "rule": "corroboration_cap",
            "points": score - raw_total,
            "reason": cap_reason,
            "evidence": {
                "independent_indicator_count": len(independent_indicators),
                "corroborating_groups": sorted(corroborating_groups),
                "high_severity_indicators": sorted(high_severity_indicators),
                "score_cap": score_cap,
            },
        })
    band = classify_risk_band(score)
    return {"score": score, "raw_total": raw_total, "risk_band": band, "score_breakdown": evidence,
            "weights": w, "corroboration": {
                "independent_indicator_count": len(independent_indicators),
                "evidence_groups": sorted(corroborating_groups),
                "high_severity_indicators": sorted(high_severity_indicators),
                "required_groups_for_high_risk": 3,
                "score_cap": score_cap,
                "cap_reason": cap_reason,
            }}


def build_alignment_summary(
    headers: dict[str, Any], iocs: dict[str, Any], analyses: list[dict[str, Any]],
    vt_results: dict[str, Any],
) -> dict[str, Any]:
    """Summarize sender, authentication, IOC, and attachment evidence against benign baselines."""
    header_alignment = headers.get("header_alignment", {})
    auth_alignment = headers.get("authentication_alignment", {})
    inspections = iocs.get("url_inspections", [])
    aligned_urls = [
        item.get("url") for item in inspections
        if item.get("sender_domain_alignment", {}).get("status") == "aligned"
    ]
    external_urls = [
        item.get("url") for item in inspections
        if item.get("sender_domain_alignment", {}).get("status") == "external"
    ]
    lookalike_codes = {
        "punycode_domain", "mixed_script_hostname", "confusable_characters",
        "identity_lookalike_host",
    }
    lookalike_urls = [
        item.get("url") for item in inspections
        if any(finding.get("code") in lookalike_codes for finding in item.get("findings", []))
    ]
    if not inspections:
        url_status = "no_urls"
    elif lookalike_urls:
        url_status = "lookalike_detected"
    elif external_urls and aligned_urls:
        url_status = "mixed_sender_aligned_and_external"
    elif external_urls:
        url_status = "external_urls"
    elif aligned_urls:
        url_status = "sender_aligned"
    else:
        url_status = "not_assessed"

    auth_results = headers.get("authentication_results", {})
    authentication_failures = {
        method: [item.get("result") for item in auth_results.get(method, [])
                 if item.get("result") in ("fail", "softfail", "permerror")]
        for method in ("spf", "dkim", "dmarc")
    }
    authentication_failures = {key: value for key, value in authentication_failures.items() if value}
    live_spf = headers.get("spf_dns_evaluation", {})
    authentication_inconclusive = any(
        item.get("result") in {"temperror", "temporary_error", "timeout", "lookup_error", "inconclusive"}
        for entries in auth_results.values() for item in entries
    )
    live_spf_status = live_spf.get("status")
    all_three_auth_pass = all(
        any(item.get("result") == "pass" for item in auth_results.get(method, []))
        and not any(
            item.get("result") in {"fail", "softfail", "permerror", "temperror"}
            for item in auth_results.get(method, [])
        )
        for method in ("spf", "dkim", "dmarc")
    )
    authentication_status = (
        "failure_observed" if authentication_failures or live_spf_status in
        ("fail", "softfail", "permerror")
        else "inconclusive" if authentication_inconclusive or live_spf_status in
        ("temperror", "temporary_error", "timeout", "lookup_error", "inconclusive", "unavailable")
        else "pass_observed" if all_three_auth_pass
        else "not_assessed"
    )

    trigger_files = [item.get("filename") for item in analyses if item.get("local_static_trigger")]
    high_signal_hits = sum(
        hit.get("category") == "high_signal"
        for item in analyses for hit in item.get("keyword_hits", [])
    )
    context_hits = sum(
        hit.get("category") == "low_weight_context"
        for item in analyses for hit in item.get("keyword_hits", [])
    )
    risky_members = [
        {"archive": item.get("filename"), "member": member.get("name")}
        for item in analyses for member in item.get("zip", {}).get("members", [])
        if member.get("risky_extension")
    ]
    encrypted_members = [
        {"archive": item.get("filename"), "member": member.get("name")}
        for item in analyses for member in item.get("zip", {}).get("members", [])
        if member.get("encrypted")
    ]
    uninspected_members = [
        {
            "archive": item.get("filename"),
            "member": member.get("name"),
            "status": member.get("inspection_status", "not_extracted"),
        }
        for item in analyses for member in item.get("zip", {}).get("members", [])
        if member.get("inspection_status", "not_extracted") != "staged"
    ]
    suspicious_filenames = [
        {
            "filename": item.get("original_filename", item.get("filename")),
            "anomalies": item.get("filename_analysis", {}).get("anomalies", []),
        }
        for item in analyses if item.get("filename_analysis", {}).get("anomalies")
    ]
    attachment_status = (
        "no_attachments" if not analyses else
        "local_triggers_present" if trigger_files else "no_local_trigger_detected"
    )
    url_vt_submissions = vt_results.get("url_submissions", [])
    url_vt_accepted = [
        item for item in url_vt_submissions
        if item.get("submission_status") == "accepted_for_analysis"
    ]
    url_vt_malicious = [
        {
            "url": item.get("url"),
            "malicious_engines": _vt_malicious_count(item),
            "suspicious_engines": _vt_suspicious_count(item),
        }
        for item in url_vt_accepted if _vt_malicious_count(item) > 0
    ]
    url_vt_suspicious = [
        {
            "url": item.get("url"),
            "malicious_engines": _vt_malicious_count(item),
            "suspicious_engines": _vt_suspicious_count(item),
        }
        for item in url_vt_accepted
        if _vt_malicious_count(item) == 0 and _vt_suspicious_count(item) > 0
    ]
    file_vt_lookups = [
        item for item in vt_results.get("lookups", [])
        if item.get("resource_type") == "files"
        and item.get("lookup_status") != "skipped_quota"
    ]
    return {
        "sender_header_alignment": {
            "status": header_alignment.get("status", "not_assessed"),
            "from_domain": header_alignment.get("from_domain"),
            "reply_to_domain": header_alignment.get("reply_to_domain"),
            "return_path_domain": header_alignment.get("return_path_domain"),
            "domain_mismatches": header_alignment.get("domain_mismatches", []),
            "display_name": header_alignment.get("display_name"),
            "suspicious_display_name_domain_discrepancy": header_alignment.get(
                "suspicious_display_name_domain_discrepancy", False
            ),
        },
        "authentication_spf_alignment": {
            "status": authentication_status,
            "authentication_failures": authentication_failures,
            "live_spf_status": live_spf.get("status", "not_evaluated"),
            "live_spf_comparison": auth_alignment.get("live_spf_comparison", "not_comparable"),
            "live_spf_scope": live_spf.get("scope"),
            "spf_dns_query_status": live_spf.get("dns_query_status"),
        },
        "url_ioc_alignment": {
            "status": url_status,
            "expected_sender_domain": headers.get("from_domain"),
            "url_count": len(inspections),
            "sender_aligned_urls": aligned_urls,
            "external_urls": external_urls,
            "lookalike_urls": lookalike_urls,
            "virustotal_submission_count": len(url_vt_accepted),
            "virustotal_quota_skipped_count": sum(
                item.get("submission_status") == "skipped_quota"
                for item in url_vt_submissions
            ),
            "virustotal_scan_completed_count": sum(
                item.get("analysis_summary", {}).get("status") == "completed"
                for item in url_vt_accepted
            ),
            "virustotal_malicious_urls": url_vt_malicious,
            "virustotal_suspicious_urls": url_vt_suspicious,
            "note": "External hosting alone is not proof of phishing; lookalike signals carry more weight.",
        },
        "attachment_trigger_alignment": {
            "status": attachment_status,
            "staged_file_count": len(analyses),
            "local_trigger_files": trigger_files,
            "high_signal_keyword_hit_count": high_signal_hits,
            "context_only_keyword_hit_count": context_hits,
            "risky_archive_members": risky_members,
            "encrypted_archive_members": encrypted_members,
            "uninspected_archive_members": uninspected_members,
            "suspicious_filenames": suspicious_filenames,
            "yara_match_count": sum(len(item.get("yara_matches", [])) for item in analyses),
            "active_pdf_file_count": sum(bool(item.get("pdf", {}).get("active_tokens")) for item in analyses),
            "unsigned_or_unverified_pe_count": sum(
                bool(item.get("pe", {}).get("is_pe"))
                and item.get("pe", {}).get("authenticode", {}).get("available")
                and str(item.get("pe", {}).get("authenticode", {}).get("status", "")).casefold()
                not in ("ok", "verified", "trusted", "valid", "true")
                for item in analyses
            ),
            "virustotal_mode": vt_results.get("mode", "skip"),
            "virustotal_file_hash_lookup_count": len(file_vt_lookups),
            "virustotal_upload_count": len(vt_results.get("uploads", [])),
            "virustotal_upload_skip_count": len(vt_results.get("upload_skips", [])),
        },
        "legitimate_baseline": {
            "headers": "From, Reply-To, and Return-Path should be attributable to the same sender; display-name consistency is only a heuristic.",
            "authentication": "Authentication-Results should agree with independently evaluated SPF where the DNS data and public sending IP permit comparison; SPF alone does not establish DMARC alignment.",
            "urls": "Hosts should be explainable in the sender or business context; external URLs are contextual, while IDN/confusable/lookalike and structural tricks are higher-signal.",
            "attachments": "Context-only words are not proof; execution, persistence, obfuscation, archive, active-document, PE, YARA, and reputation findings require evidence-based review.",
        },
    }


def _compact_keyword_hits(hits: list[dict[str, Any]], limit: int = 100) -> dict[str, Any]:
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for hit in hits:
        keyword = str(hit.get("keyword", ""))
        category = str(hit.get("category", "indicator"))
        key = (keyword.casefold(), category)
        entry = grouped.setdefault(key, {
            "keyword": keyword, "category": category, "hit_count": 0, "contexts": [],
        })
        entry["hit_count"] += 1
        context = str(hit.get("context", "")).strip()
        if context:
            excerpt = context[:180]
            if len(context) > 180:
                excerpt += "..."
            if excerpt not in entry["contexts"] and len(entry["contexts"]) < 2:
                entry["contexts"].append(excerpt)
    priority = {"high_signal": 0, "indicator": 1, "low_weight_context": 2}
    ordered = sorted(
        grouped.values(),
        key=lambda item: (
            priority.get(item["category"], 3), -item["hit_count"], item["keyword"].casefold()
        ),
    )
    return {
        "total_hits": len(hits),
        "unique_keywords": len(ordered),
        "items": ordered[:limit],
        "omitted_unique_keywords": max(0, len(ordered) - limit),
    }


def _compact_nested_value(value: Any, depth: int = 0) -> Any:
    if isinstance(value, str):
        return value if len(value) <= 500 else value[:500] + "... [truncated]"
    if depth >= 5:
        return "[nested value truncated]"
    if isinstance(value, list):
        return [_compact_nested_value(item, depth + 1) for item in value[:40]]
    if isinstance(value, dict):
        keys = list(value)[:40]
        compacted = {key: _compact_nested_value(value[key], depth + 1) for key in keys}
        if len(value) > len(keys):
            compacted["_omitted_keys"] = len(value) - len(keys)
        return compacted
    return value


def compact_report(report: dict[str, Any], max_keyword_items: int = 100) -> dict[str, Any]:
    """Reduce duplicate/raw attachment data while retaining forensic summaries and context."""
    compact = copy.deepcopy(report)
    indicators = compact.get("indicators", {})
    if isinstance(indicators, dict):
        if indicators.get("url_inspections") is not None:
            indicators.pop("urls", None)
            indicators["url_list_deduplicated_into_inspections"] = True
            for inspection in indicators["url_inspections"]:
                alignment = inspection.get("sender_domain_alignment")
                if isinstance(alignment, dict):
                    alignment.pop("lookalike_findings", None)
        if indicators.get("domain_intelligence") is not None:
            indicators.pop("domains", None)
            indicators["domain_list_deduplicated_into_intelligence"] = True
    headers = compact.get("headers", {})
    if isinstance(headers, dict):
        headers.pop("header_domain_mismatches", None)
        auth_alignment = headers.get("authentication_alignment", {})
        if isinstance(auth_alignment, dict):
            auth_alignment.pop("authentication_results", None)
            auth_alignment.pop("spf_scope", None)
        raw_auth_headers = list(dict.fromkeys(headers.get("authentication_result_headers", [])))
        auth_header_indexes = {value: index for index, value in enumerate(raw_auth_headers)}
        headers["authentication_result_headers"] = [
            value if len(value) <= 800 else value[:800] + "... [truncated]"
            for value in raw_auth_headers
        ]
        parsed_auth = headers.get("authentication_results", {})
        for entries in parsed_auth.values() if isinstance(parsed_auth, dict) else []:
            for entry in entries:
                raw_header = entry.pop("header", None)
                if raw_header in auth_header_indexes:
                    entry["header_reference"] = auth_header_indexes[raw_header]
        for message in headers.get("messages", []):
            message.pop("received", None)
            message.pop("authentication_results", None)
            all_headers = message.pop("all_headers", {})
            if isinstance(all_headers, dict):
                omitted = {"received", "authentication-results"}
                standard = {
                    "from", "to", "reply-to", "return-path", "subject", "date", "message-id",
                }
                other_headers = {
                    key: values for key, values in all_headers.items()
                    if key.casefold() not in omitted | standard
                }
                if other_headers:
                    message["other_headers"] = _compact_nested_value(other_headers)
        if "received_chain" in headers:
            headers["received_header_copies_in_messages_omitted"] = True
    risk = compact.get("risk")
    if isinstance(risk, dict):
        risk.pop("weights", None)
        risk["weights_omitted_from_compact_report"] = True
        for evidence in risk.get("score_breakdown", []):
            rule = evidence.get("rule")
            detail = evidence.get("evidence")
            if rule == "risky_archive_member" and isinstance(detail, list):
                evidence["evidence"] = {"member_count": len(detail)}
            elif rule == "suspicious_filename" and isinstance(detail, dict):
                evidence["evidence"] = {
                    "anomalies": detail.get("anomalies", []),
                    "apparent_document_extensions": detail.get("apparent_document_extensions", []),
                    "final_extension": detail.get("final_extension"),
                }
    alignment_summary = compact.get("alignment_summary", {})
    if isinstance(alignment_summary, dict):
        sender_alignment = alignment_summary.get("sender_header_alignment", {})
        if isinstance(sender_alignment, dict) and "domain_mismatches" in sender_alignment:
            mismatches = sender_alignment.pop("domain_mismatches")
            sender_alignment["domain_mismatch_count"] = len(mismatches)
        url_alignment = alignment_summary.get("url_ioc_alignment", {})
        if isinstance(url_alignment, dict):
            for key, summary_key in (
                ("sender_aligned_urls", "sender_aligned_url_count"),
                ("external_urls", "external_url_count"),
                ("lookalike_urls", "lookalike_url_count"),
                ("virustotal_malicious_urls", "virustotal_malicious_url_count"),
                ("virustotal_suspicious_urls", "virustotal_suspicious_url_count"),
            ):
                value = url_alignment.pop(key, [])
                url_alignment[summary_key] = len(value)
        attachment_alignment = alignment_summary.get("attachment_trigger_alignment", {})
        if isinstance(attachment_alignment, dict):
            trigger_files = attachment_alignment.pop("local_trigger_files", [])
            attachment_alignment["local_trigger_file_count"] = len(trigger_files)
            for key, summary_key in (
                ("risky_archive_members", "risky_archive_member_count"),
                ("encrypted_archive_members", "encrypted_archive_member_count"),
                ("uninspected_archive_members", "uninspected_archive_member_count"),
                ("suspicious_filenames", "suspicious_filename_count"),
            ):
                value = attachment_alignment.pop(key, [])
                attachment_alignment[summary_key] = len(value)
    staging = compact.get("staging", {})
    for item in staging.get("files", []) if isinstance(staging, dict) else []:
        item.pop("strings", None)
        item.pop("zip_members", None)
        if item.get("from_zip"):
            item.pop("original_filename", None)
        filename_analysis = item.get("filename_analysis")
        if isinstance(filename_analysis, dict):
            filename_analysis.pop("original_name", None)
            filename_analysis.pop("safe_staged_name", None)
        hits = item.pop("keyword_hits", [])
        item["keyword_hit_summary"] = _compact_keyword_hits(hits, max_keyword_items)
        item["raw_strings_omitted"] = True
        parsed_lnk = item.get("lnk", {}).get("parsed")
        if parsed_lnk is not None:
            item["lnk"]["parsed"] = _compact_nested_value(parsed_lnk)
    virustotal = compact.get("virustotal", {})
    if isinstance(virustotal, dict):
        for collection in ("lookups", "url_submissions", "uploads"):
            for result in virustotal.get(collection, []):
                if isinstance(result, dict) and "data" in result:
                    result.pop("data", None)
                    result["raw_response_data_omitted"] = True
    compact["report_compaction"] = {
        "profile": "compact",
        "raw_extracted_strings_omitted": True,
        "keyword_hits_deduplicated": True,
        "received_chain_preserved_once": True,
        "authentication_result_headers_deduplicated": True,
        "zip_members_preserved_under_file_zip_only": True,
        "attachment_member_names_preserved_once": True,
        "risk_weights_omitted": True,
        "virustotal_raw_response_data_omitted": True,
        "virustotal_analysis_statistics_preserved": True,
    }
    return compact


def _gemini_synthesis(report: dict[str, Any], api_key: str,
                      timeout: float = 30.0,
                      batch_api_state: dict[str, Any] | None = None) -> dict[str, Any]:
    """Correlate the structured report through the Gemini generateContent REST API."""
    model = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")
    endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    compact = compact_report(report, max_keyword_items=60)
    prompt = (
        "You are a defensive email-security triage assistant writing for a non-technical reader. "
        "Independently assess the complete structured evidence and give your own verdict: LOW RISK, "
        "SUSPICIOUS, or LIKELY PHISHING. Do not copy or automatically follow risk.risk_band or "
        "risk.score; treat the local score as one input, explain whether you agree with it, and why. "
        "Do not let one weak indicator decide the verdict. Weigh corroborating evidence such as "
        "authentication failures, sender-identity mismatches, and suspicious attachment behavior. "
        "Unavailable domain age is a weak uncertainty signal only and is never proof by itself; "
        "an unscanned VirusTotal result is unknown, not evidence of safety or maliciousness. "
        "Separate observed facts from uncertainty, do not claim file execution or "
        "device compromise from static findings, and give practical defensive next steps. "
        "Do not execute, reproduce, or expand any attachment content.\n\n"
        "The report is compacted: raw extracted strings and attachment source-code dumps are omitted. "
        "Use keyword hit counts and brief context excerpts instead. Keep the answer concise and use these "
        "headings: 'Gemini's independent verdict', 'Why', 'How this compares with the local score', "
        "'What to do next', and 'Limitations'. State a confidence level and include the strongest "
        "evidence both for and against phishing. Explain technical terms in everyday language.\n\n"
        "Structured triage report:\n" + json.dumps(compact, ensure_ascii=True)
    )
    payload = json.dumps({
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 2048},
    }).encode("utf-8")
    headers = {"Content-Type": "application/json", "x-goog-api-key": api_key}
    for attempt in range(MAX_NETWORK_ATTEMPTS):
        if batch_api_state is not None:
            used_calls = int(batch_api_state.get("gemini_calls", 0))
            if used_calls >= MAX_BATCH_GEMINI_CALLS:
                LOG.warning("Gemini batch request cap reached; skipping this file's synthesis")
                return {
                    "enabled": True, "model": model,
                    "error": "Batch Gemini request cap reached",
                }
            batch_api_state["gemini_calls"] = used_calls + 1
        request = Request(endpoint, data=payload, headers=headers, method="POST")
        try:
            _pace_batch_api(batch_api_state)
            with urlopen(request, timeout=timeout) as response:
                data = json.loads(response.read(2_000_000).decode("utf-8", errors="replace"))
            candidates = data.get("candidates", [])
            parts = candidates[0].get("content", {}).get("parts", []) if candidates else []
            summary = "\n".join(part.get("text", "") for part in parts if isinstance(part, dict)).strip()
            if not summary:
                LOG.warning("Gemini returned no synthesis text")
                return {"enabled": True, "model": model, "error": "Gemini returned no synthesis text"}
            return {"enabled": True, "model": model, "summary": summary}
        except HTTPError as exc:
            if (exc.code == 429 or exc.code >= 500) and attempt + 1 < MAX_NETWORK_ATTEMPTS:
                delay = _retry_delay(attempt, exc.headers.get("Retry-After") if exc.headers else None)
                time.sleep(delay)
                continue
            LOG.error("Gemini synthesis failed with HTTP %d", exc.code)
            return {"enabled": True, "model": model, "error": f"HTTP {exc.code}"}
        except (URLError, TimeoutError, OSError) as exc:
            if attempt + 1 < MAX_NETWORK_ATTEMPTS:
                delay = _retry_delay(attempt)
                time.sleep(delay)
                continue
            LOG.error("Gemini synthesis exhausted retries: %s", exc)
            return {"enabled": True, "model": model, "error": str(exc)}
        except (json.JSONDecodeError, AttributeError, TypeError) as exc:
            LOG.error("Gemini returned an invalid response: %s", exc)
            return {"enabled": True, "model": model, "error": f"Invalid Gemini response: {exc}"}
    return {"enabled": True, "model": model, "error": "Gemini retry limit reached"}


def build_json_and_optional_gemini(
    report: dict[str, Any], enabled: bool = False, api_key: str | None = None,
    skipped_reason: str | None = None,
    batch_api_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Attach optional Gemini synthesis and preserve the report when it is unavailable."""
    if not enabled:
        report["gemini_synthesis"] = {"enabled": False}
        if skipped_reason:
            report["gemini_synthesis"]["skipped_reason"] = skipped_reason
    elif not api_key:
        LOG.warning("Gemini synthesis skipped because the API key is missing")
        report["gemini_synthesis"] = {"enabled": False, "skipped_reason": "missing_api_key"}
    else:
        LOG.info("GEMINI REPORT STARTED")
        report["gemini_synthesis"] = _gemini_synthesis(
            report, api_key, batch_api_state=batch_api_state
        )
    return report


def _console_verdict(risk_band: str) -> str:
    verdicts = {
        "low risk": "LOW RISK",
        "suspicious": "SUSPICIOUS",
        "high-risk phishing": "HIGH-RISK PHISHING",
    }
    return verdicts[risk_band]


def _markdown_inline_to_safe_html(text: str) -> str:
    escaped = html_lib.escape(text, quote=False)
    escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    escaped = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", escaped)
    return re.sub(r"(?<!\*)\*([^*\n]+)\*(?!\*)", r"<em>\1</em>", escaped)


def _markdown_to_safe_html(markdown_text: str) -> str:
    output: list[str] = []
    paragraph: list[str] = []
    list_tag: str | None = None

    def flush_paragraph() -> None:
        if paragraph:
            output.append(
                f"<p>{_markdown_inline_to_safe_html(' '.join(paragraph))}</p>"
            )
            paragraph.clear()

    def close_list() -> None:
        nonlocal list_tag
        if list_tag:
            output.append(f"</{list_tag}>")
            list_tag = None

    for line in markdown_text.splitlines():
        stripped = line.strip()
        if not stripped:
            flush_paragraph()
            close_list()
            continue

        heading = re.match(r"^(#{1,6})\s+(.+)$", stripped)
        if heading:
            flush_paragraph()
            close_list()
            level = len(heading.group(1))
            content = _markdown_inline_to_safe_html(heading.group(2))
            output.append(f"<h{level}>{content}</h{level}>")
            continue

        if re.fullmatch(r"(?:-{3,}|_{3,}|\*{3,})", stripped):
            flush_paragraph()
            close_list()
            output.append("<hr>")
            continue

        unordered = re.match(r"^[-*+]\s+(.+)$", stripped)
        ordered = re.match(r"^\d+[.)]\s+(.+)$", stripped)
        if unordered or ordered:
            flush_paragraph()
            desired_tag = "ul" if unordered else "ol"
            if list_tag != desired_tag:
                close_list()
                output.append(f"<{desired_tag}>")
                list_tag = desired_tag
            item_text = (unordered or ordered).group(1)
            output.append(f"<li>{_markdown_inline_to_safe_html(item_text)}</li>")
            continue

        close_list()
        paragraph.append(stripped)

    flush_paragraph()
    close_list()
    return "\n".join(output)


def _render_gemini_report(report: dict[str, Any], output_format: str) -> str:
    synthesis = report.get("gemini_synthesis", {})
    summary = synthesis.get("summary") if isinstance(synthesis, dict) else None
    if not isinstance(summary, str) or not summary.strip():
        raise ValueError("A successful Gemini summary is required to create its separate report")
    risk = report.get("risk", {})
    risk_band = str(risk.get("risk_band", ""))
    score = risk.get("score")
    verdict = _console_verdict(risk_band)
    input_info = report.get("input", {})
    email_name = Path(str(input_info.get("eml_path", "email"))).name
    note = (
        "Gemini's verdict is an independent advisory assessment. The displayed score and risk "
        "band come from local triage rules; neither result proves an email is safe or malicious."
    )
    if output_format == "txt":
        return (
            f"Phishing email triage: {email_name}\n"
            f"Assessment: {verdict} ({risk_band})\n"
            f"Risk score: {score}/100\n\n"
            "Gemini explanation\n"
            "------------------\n"
            f"{summary.strip()}\n\n"
            f"Note: {note}\n"
        )
    escaped_name = html_lib.escape(email_name)
    escaped_verdict = html_lib.escape(verdict)
    escaped_band = html_lib.escape(risk_band)
    formatted_summary = _markdown_to_safe_html(summary.strip())
    escaped_note = html_lib.escape(note)
    return (
        "<!doctype html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>Email triage - {escaped_name}</title>"
        "<style>"
        "body{font-family:Segoe UI,Arial,sans-serif;line-height:1.55;max-width:900px;"
        "margin:2rem auto;padding:0 1rem;color:#1f2937;background:#f8fafc}"
        "main{background:white;border:1px solid #dbe3ec;border-radius:12px;padding:1.5rem}"
        ".verdict{font-weight:700;font-size:1.2rem;padding:.2rem .55rem;border-radius:5px;"
        "background:#e2e8f0;display:inline-block}"
        ".summary{overflow-wrap:anywhere}.summary p{margin:.65rem 0}"
        ".summary h1,.summary h2,.summary h3{margin:1rem 0 .4rem}"
        ".summary ul,.summary ol{padding-left:1.5rem}.summary code{"
        "font-family:Consolas,monospace;background:#f1f5f9;padding:.1rem .25rem}"
        ".note{border-left:4px solid #64748b;padding:.6rem 1rem;background:#f1f5f9}"
        "</style></head><body><main>"
        f"<h1>Email triage summary</h1><p><strong>File:</strong> {escaped_name}</p>"
        f'<p><strong>Assessment:</strong> <span class="verdict">{escaped_verdict}</span> '
        f"({escaped_band}; score {html_lib.escape(str(score))}/100)</p>"
        "<h2>Gemini's explanation</h2>"
        f'<div class="summary">{formatted_summary}</div>'
        f'<p class="note">{escaped_note}</p>'
        "</main></body></html>\n"
    )


def _resolve_eml_files(input_path: Path) -> tuple[list[Path], int, int]:
    path = input_path.expanduser()
    if path.is_file():
        return [path], 0, 0
    if not path.exists():
        LOG.error("Input path does not exist: %s", path)
        return [], 0, 1
    if not path.is_dir():
        LOG.error("Input path is neither a file nor a directory: %s", path)
        return [], 0, 1
    try:
        candidates = sorted(
            (child for child in path.iterdir()
             if child.is_file() and child.suffix.casefold() == ".eml"),
            key=lambda child: child.name.casefold(),
        )
    except OSError as exc:
        LOG.error("Could not scan input directory %s: %s", path, exc)
        return [], 0, 1

    files: list[Path] = []
    seen: set[tuple[str, int]] = set()
    duplicates = 0
    failures = 0
    for candidate in candidates:
        try:
            identity = (candidate.name.casefold(), candidate.stat().st_size)
        except OSError as exc:
            LOG.error("Could not inspect EML file %s: %s", candidate.name, exc)
            failures += 1
            continue
        if identity in seen:
            LOG.info("Skipping duplicate EML file %s (same case-folded name and size)",
                     candidate.name)
            duplicates += 1
            continue
        seen.add(identity)
        files.append(candidate)
    LOG.info(
        "EML INPUT SCAN DONE (%d file(s), %d duplicate(s) skipped)",
        len(files), duplicates,
    )
    return files, duplicates, failures


def _allocate_report_paths(
    eml_path: Path, json_dir: Path, html_dir: Path,
) -> tuple[str, Path, Path]:
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    stem = eml_path.stem.strip(" .") or "email"
    suffix = 1
    while True:
        component = f"{stem}+{timestamp}" + (f"_{suffix}" if suffix > 1 else "")
        json_path = json_dir / f"{component}.json"
        html_path = html_dir / f"{component}.html"
        if not json_path.exists() and not html_path.exists():
            return component, json_path, html_path
        suffix += 1


def _write_verified_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    expected_size = len(text.encode("utf-8"))
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(text)
        stream.flush()
    if not path.is_file() or path.stat().st_size != expected_size:
        raise OSError(f"Output verification failed for {path}")


def _fallback_html_summary(report: dict[str, Any]) -> str:
    synthesis = report.get("gemini_synthesis")
    reason = "Gemini summary unavailable"
    if isinstance(synthesis, dict):
        if synthesis.get("enabled") is False:
            reason = f"Gemini was skipped ({synthesis.get('skipped_reason', 'disabled')})"
        elif synthesis.get("error"):
            reason = f"Gemini summary unavailable ({synthesis['error']})"
    risk = report.get("risk", {})
    risk_band = str(risk.get("risk_band", "unknown"))
    verdict = {
        "low risk": "LOW RISK",
        "suspicious": "SUSPICIOUS",
        "high-risk phishing": "HIGH-RISK PHISHING",
    }.get(risk_band, risk_band.upper())
    email_name = Path(str(report.get("input", {}).get("eml_path", "email"))).name
    score = html_lib.escape(str(risk.get("score", "unknown")))
    return (
        "<!doctype html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>Email triage - {html_lib.escape(email_name)}</title>"
        "<style>body{font-family:Segoe UI,Arial,sans-serif;line-height:1.55;"
        "max-width:850px;margin:2rem auto;padding:0 1rem;color:#1f2937;"
        "background:#f8fafc}main{background:white;border:1px solid #dbe3ec;"
        "border-radius:12px;padding:1.5rem}.note{border-left:4px solid #64748b;"
        "padding:.6rem 1rem;background:#f1f5f9}</style></head><body><main>"
        "<h1>Email triage summary</h1>"
        f"<p><strong>File:</strong> {html_lib.escape(email_name)}</p>"
        f"<p><strong>Local assessment:</strong> {html_lib.escape(verdict)} "
        f"({html_lib.escape(risk_band)}; score {score}/100)</p>"
        f"<p class=\"note\">{html_lib.escape(reason)}. This summary is based on "
        "the local structured analysis; it does not prove that the email is safe "
        "or malicious.</p></main></body></html>\n"
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Defensive email and artifact triage for one EML file or a flat directory.\n"
            "By default, the input is ./artifacts in the current working directory.\n\n"
            "Two-stage workflow:\n"
            "  1. Run fast local analysis first: inspect message headers and authentication,\n"
            "     extract URLs and domains, perform bounded DNS/RDAP enrichment, and scan\n"
            "     attachments with available local parsers and YARA rules.\n"
            "  2. Optionally run targeted VirusTotal and/or Gemini analysis with --vt and\n"
            "     --gemini after reviewing the local results.\n\n"
            "VirusTotal is skipped by default. On an interactive terminal, --vt enables\n"
            "its mode prompt; --gemini enables Gemini report correlation. API keys may\n"
            "be supplied through VIRUSTOTAL_API_KEY and GEMINI_API_KEY, or prompted for\n"
            "when the corresponding option is enabled."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Options and runtime behavior:\n"
            "  --vt             Explicitly enable the interactive VirusTotal mode prompt;\n"
            "                   lookups and uploads remain subject to mode selection and consent.\n"
            "  --gemini         Enable Gemini report correlation (requires GEMINI_API_KEY\n"
            "                   or an interactive key prompt).\n"
            "  --compact-json   Deduplicate report data and omit raw extracted attachment strings.\n"
            "  Encrypted/password-protected attachments can still prompt for a password\n"
            "  during interactive local analysis.\n\n"
            "Examples:\n"
            "  python phish_triage_3.py\n"
            "  python phish_triage_3.py artifacts\\message.eml --vt\n"
            "  python phish_triage_3.py --gemini --compact-json"
        ),
    )
    parser.add_argument(
        "eml_path", nargs="?", type=Path,
        help="Path to an EML file or flat input directory (default: ./artifacts)",
    )
    parser.add_argument(
        "--json-out", type=Path,
        help="Also save a JSON copy here (batch runs add a unique file name)",
    )
    parser.add_argument(
        "--compact-json",
        action="store_true",
        help="Deduplicate report data and omit raw extracted attachment strings",
    )
    parser.add_argument(
        "--vt",
        action="store_true",
        help="Enable the interactive VirusTotal mode prompt",
    )
    parser.add_argument("--gemini", action="store_true", help="Enable Gemini API report correlation (requires GEMINI_API_KEY)")
    parser.add_argument(
        "--gemini-out", type=Path,
        help="Also save a Gemini report copy here as .html or .txt",
    )
    return parser


def _process_eml_file(
    eml_path: Path, args: argparse.Namespace, config: dict[str, Any],
    runtime: dict[str, Any], batch_caches: dict[str, Any],
    json_dir: Path, html_dir: Path, multiple_files: bool,
) -> str:
    stage: dict[str, Any] | None = None
    component, json_path, html_path = _allocate_report_paths(
        eml_path, json_dir, html_dir
    )
    source_resolved = eml_path.resolve()

    def custom_output_path(template: Path | None, extension: str) -> Path | None:
        if template is None:
            return None
        requested = template.expanduser()
        if not multiple_files:
            return requested
        suffix = requested.suffix or extension
        candidate = requested.with_name(f"{component}{suffix}")
        index = 2
        while candidate.exists():
            candidate = requested.with_name(f"{component}_{index}{suffix}")
            index += 1
        return candidate

    legacy_json_path = custom_output_path(args.json_out, ".json")
    legacy_gemini_path = custom_output_path(args.gemini_out, ".html")
    json_destinations = [json_path]
    html_destinations = [html_path]
    if legacy_json_path:
        json_destinations.append(legacy_json_path)
    if legacy_gemini_path:
        html_destinations.append(legacy_gemini_path)
    resolved_json = {path.resolve() for path in json_destinations}
    resolved_html = {path.resolve() for path in html_destinations}
    resolved_destinations = resolved_json | resolved_html
    if source_resolved in resolved_destinations:
        raise ValueError(f"An output path would overwrite the source email: {eml_path}")
    if resolved_json & resolved_html:
        raise ValueError("JSON and HTML/Gemini output paths must be separate")

    try:
        LOG.info("EMAIL ANALYSIS STARTED: %s", eml_path.name)
        parsed = parse_eml_resilient(eml_path)
        headers = analyze_headers_and_spf(
            parsed, batch_caches["enrichment"]["dns_records"]
        )
        iocs = extract_and_enrich_iocs(
            parsed, headers, NETWORK_TIMEOUT,
            batch_cache=batch_caches["enrichment"],
        )
        LOG.success("URL_ANALYSIS DONE: %s", eml_path.name)
        stage = stage_and_unpack_zip(parsed["attachments"], runtime)
        analyses = []
        total_files = len(stage["items"])
        LOG.info("FILE SCANNING STARTED (%d file(s))", total_files)
        for file_index, item in enumerate(stage["items"], start=1):
            LOG.info(
                "SCANNING FILE %d/%d: %s",
                file_index, total_files, item["filename"],
            )
            analysis = detect_file_type_and_scan(
                item, config["keywords"], config["yara_rules"]
            )
            analysis["_staged_path"] = item["staged_path"]
            analyses.append(analysis)
            LOG.success(
                "FILE SCAN DONE (%s): %s",
                item["filename"], analysis["detected_file_type"],
            )
        LOG.success("FILE_ATTACHMENT DONE (%d file(s))", len(analyses))

        if runtime["vt_mode"] == "skip":
            if runtime.get("vt_skip_reason") == "missing_api_key":
                LOG.warning("VIRUSTOTAL SKIPPED (API key missing)")
            else:
                LOG.info("VIRUSTOTAL SKIPPED")
        elif (
            runtime["vt_mode"] == "lookup-url-scan-and-gated-upload"
            and runtime["allow_vt_upload"]
        ):
            LOG.info("UPLOADING TO VIRUSTOTAL")
        else:
            LOG.info("VIRUSTOTAL LOOKUP/URL SCAN STARTED")
        vt = run_virustotal_checks(
            iocs, analyses, runtime,
            batch_cache=batch_caches.get("virustotal"),
            batch_api_state=batch_caches["api_rate"],
        )
        if runtime["vt_mode"] != "skip":
            LOG.success("VIRUSTOTAL SCAN DONE")
        score = compute_weighted_score(headers, iocs, analyses, vt)
        for analysis in analyses:
            analysis.pop("_staged_path", None)
            analysis.pop("_archive_key", None)
            analysis.pop("_encrypted_archive_key", None)
        LOG.info("REPORT GENERATION STARTED")
        report = {
            "report_version": "1.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "input": {
                "eml_path": parsed["path"],
                "attachment_count": len(parsed["attachments"]),
            },
            "headers": headers,
            "indicators": iocs,
            "staging": {
                "temporary_directory": "created and cleaned automatically",
                "staged_file_count": len(analyses),
                "files": analyses,
            },
            "virustotal": vt,
            "risk": score,
            "alignment_summary": build_alignment_summary(headers, iocs, analyses, vt),
            "tooling": {
                "keyword_files": config["keyword_files"],
                "yara_files": config["yara_files"],
                "rule_load_errors": config["load_errors"],
                "optional_modules": {
                    name: _module_available(name)
                    for name in (
                        "dns", "pefile", "yara", "signify", "LnkParse3",
                        "pypdf", "rarfile", "py7zr", "msoffcrypto",
                    )
                },
            },
        }
        output_report = compact_report(report) if args.compact_json else dict(report)
        output_report.pop("gemini_synthesis", None)
        json_text = json.dumps(
            output_report, indent=2, ensure_ascii=True, default=str
        ) + "\n"
        _write_verified_text(json_path, json_text)
        LOG.success("JSON REPORT CREATED AND VERIFIED: %s", json_path)
        if legacy_json_path and legacy_json_path.resolve() != json_path.resolve():
            _write_verified_text(legacy_json_path, json_text)
            LOG.success("JSON REPORT COPY CREATED: %s", legacy_json_path)

        report = build_json_and_optional_gemini(
            report,
            enabled=runtime["gemini_enabled"],
            api_key=runtime["gemini_api_key"],
            skipped_reason=runtime["gemini_skipped_reason"],
            batch_api_state=batch_caches["api_rate"],
        )
        synthesis = report.get("gemini_synthesis", {})
        summary = synthesis.get("summary") if isinstance(synthesis, dict) else None
        if isinstance(summary, str) and summary.strip():
            LOG.success("GEMINI REPORT DONE: %s", eml_path.name)
        else:
            LOG.info("GEMINI SYNTHESIS SKIPPED OR UNAVAILABLE: %s", eml_path.name)
        html_text = (
            _render_gemini_report(report, "html")
            if isinstance(summary, str) and summary.strip()
            else _fallback_html_summary(report)
        )
        _write_verified_text(html_path, html_text)
        LOG.success("HTML SUMMARY CREATED AND VERIFIED: %s", html_path)
        if legacy_gemini_path:
            if isinstance(summary, str) and summary.strip():
                output_format = (
                    "txt" if legacy_gemini_path.suffix.casefold() == ".txt" else "html"
                )
                _write_verified_text(
                    legacy_gemini_path, _render_gemini_report(report, output_format)
                )
                LOG.success("GEMINI REPORT CREATED: %s", legacy_gemini_path)
            else:
                LOG.warning(
                    "Gemini report was not created at %s because no synthesis summary is available",
                    legacy_gemini_path,
                )
        LOG.success(
            "ANALYSIS COMPLETE: %s (score %s/100)",
            _console_verdict(score["risk_band"]), score["score"],
        )
        return score["risk_band"]
    finally:
        if stage:
            stage["temp_context"].cleanup()
            LOG.success("TEMPORARY STAGING DIRECTORY CLEANED")


def main(argv: list[str] | None = None) -> int:
    global _TERMINAL_SPINNER
    parser = _build_parser()
    args = parser.parse_args(argv)
    with _RDAP_HOST_FAILURE_LOCK:
        _RDAP_HOST_FAILURE_CACHE.clear()
        _RDAP_HTTP_RESULT_CACHE.clear()
    if args.gemini_out and not args.gemini:
        parser.error("--gemini-out requires --gemini")
    if args.gemini_out and args.gemini_out.suffix.casefold() not in {".html", ".htm", ".txt"}:
        parser.error("--gemini-out must end in .html, .htm, or .txt")
    run_started = time.perf_counter()
    spinner = _TerminalSpinner(sys.stderr, sys.stdout)
    _TERMINAL_SPINNER = spinner
    failure_count = 0
    duplicate_count = 0
    verdicts: Counter[str] = Counter()
    try:
        config = setup_logging_and_autodetect(args)
        spinner.start()
        input_path = (
            args.eml_path.expanduser()
            if args.eml_path is not None
            else Path.cwd() / "artifacts"
        )
        eml_files, duplicate_count, discovery_failures = _resolve_eml_files(input_path)
        failure_count += discovery_failures
        json_dir = Path.cwd() / "reports" / "json"
        html_dir = Path.cwd() / "reports" / "html"
        try:
            json_dir.mkdir(parents=True, exist_ok=True)
            html_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            LOG.error("Could not create batch output directories: %s", exc)
            return 2
        LOG.info("JSON reports folder: %s", json_dir)
        LOG.info("HTML summaries folder: %s", html_dir)
        if not eml_files:
            LOG.error("No EML files were available to process from %s", input_path)
            return 2
        runtime = prompt_vt_and_runtime_options(args)
        batch_caches: dict[str, Any] = {
            "enrichment": {"domains": {}, "ips": {}, "dns_records": {}},
            "api_rate": {},
        }
        if runtime["vt_mode"] != "skip" and runtime.get("vt_api_key"):
            batch_caches["virustotal"] = {
                "files": {}, "urls": {}, "used_calls": 0, "used_uploads": 0,
            }
        for eml_path in eml_files:
            try:
                risk_band = _process_eml_file(
                    eml_path, args, config, runtime, batch_caches,
                    json_dir, html_dir, len(eml_files) > 1,
                )
                verdicts[risk_band] += 1
            except (
                OSError, ValueError, UnicodeError, MessageError,
                RuntimeError, zipfile.BadZipFile,
            ) as exc:
                failure_count += 1
                LOG.error(
                    "Could not process EML %s; continuing with the batch: %s",
                    eml_path.name, exc,
                )
        elapsed = time.perf_counter() - run_started
        LOG.info("BATCH VERDICT TALLY")
        for risk_band in ("low risk", "suspicious", "high-risk phishing"):
            LOG.info("%d %s", verdicts.get(risk_band, 0), _console_verdict(risk_band))
        LOG.success(
            "BATCH COMPLETE: %d/%d processed, %d failed, %d duplicates skipped "
            "(%.2f seconds)",
            sum(verdicts.values()), len(eml_files), failure_count,
            duplicate_count, elapsed,
        )
        spinner.stop()
        print(cli_ui.style_verdicts(
            "Batch concluded: "
            + ", ".join(
                f"{verdicts.get(band, 0)} {_console_verdict(band)}"
                for band in ("low risk", "suspicious", "high-risk phishing")
            )
            + f"; {failure_count} failed; {elapsed:.2f} seconds"
        ))
        return 2 if failure_count else 0
    except KeyboardInterrupt:
        LOG.warning("Analysis interrupted; shutting down")
        return 130
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        LOG.exception("Triage failed: %s", exc)
        return 2
    finally:
        spinner.stop()
        LOG.info("TOTAL RUN DURATION: %.2f seconds", time.perf_counter() - run_started)


def _module_available(name: str) -> bool:
    try:
        import importlib.util

        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


if __name__ == "__main__":
    try:
        exit_code = main()
    except KeyboardInterrupt:
        print(
            cli_ui.colorize(
                "Analysis interrupted; shutting down",
                "yellow",
                sys.stderr,
            ),
            file=sys.stderr,
        )
        exit_code = 130
    raise SystemExit(exit_code)
