#!/usr/bin/env python3
"""Automatic login for the University of Moratuwa Wi-Fi (UoM_Wireless) — Linux baseline.

A systemd user timer and NetworkManager event watcher run this when Linux
connects to Wi-Fi or wakes from sleep, and every 2 minutes as a backstop.
A normal run costs one tiny HTTP check and writes nothing to disk when online.
Only when that check fails *and* the machine is on the UoM campus network
does it fill in the Cisco login page at wlan.uom.lk, using the credentials
saved by setup.sh (in the system keyring via secret-tool, or a 0600 user file).

Python 3.8+ standard library only (zero third-party dependencies).

Flags:  --now      ignore the 10-minute pause after a rejected login
        --verbose  print progress to stdout (used by login-now.sh and setup.sh)
"""

import collections
import fcntl
import http.client
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from http.cookiejar import CookieJar

KEYRING_SERVICE = os.environ.get("UOM_KEYRING_SERVICE", "uom-wifi-autologin")
# The campus Cisco wireless controller serves its login page here (wlan.uom.lk -> 1.1.1.1 on campus).
PORTAL_URL = os.environ.get("UOM_PORTAL_URL", "https://wlan.uom.lk/login.html")
CHECK_URL = os.environ.get("UOM_CHECK_URL", "http://captive.apple.com/hotspot-detect.html")
# The campus DHCP hands out the search domain wifi.uom.lk. A cafe hotspot won't,
# so the password is never sent to a login page anywhere else.
CAMPUS_DOMAIN = "uom.lk"
# Only for offline test harnesses: comma-separated hosts treated as the UoM portal.
TEST_HOSTS = set(filter(None, os.environ.get("UOM_TEST_HOSTS", "").split(",")))

DATA_DIR = os.path.expanduser(
    os.environ.get("UOM_DATA_DIR", os.path.join(os.environ.get("XDG_DATA_HOME", "~/.local/share"), "uom-autologin"))
)
STATE_DIR = os.path.expanduser(
    os.environ.get("UOM_STATE_DIR", os.path.join(os.environ.get("XDG_STATE_HOME", "~/.local/state"), "uom-autologin"))
)
CRED_FILE = os.environ.get("UOM_CRED_FILE", os.path.join(DATA_DIR, "credentials.json"))
STATE_FILE = os.path.join(STATE_DIR, "state.json")
LOG_FILE = os.path.join(STATE_DIR, "autologin.log")

FAIL_BACKOFF = 10 * 60  # after the portal rejects the login, wait 10 min before trying again
UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

VERBOSE = "--verbose" in sys.argv
FORCE = "--now" in sys.argv

# The portal's certificate doesn't match its address; we only talk to it on campus.
_PORTAL_TLS = ssl.create_default_context()
_PORTAL_TLS.check_hostname = False
_PORTAL_TLS.verify_mode = ssl.CERT_NONE


# ---------------------------------------------------------------- utilities

def log(msg, quiet=False):
    """Writes to autologin.log (unless quiet) and prints when --verbose is set."""
    if VERBOSE:
        print(msg, flush=True)
    if quiet:
        return
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        if os.path.exists(LOG_FILE) and os.path.getsize(LOG_FILE) > 256 * 1024:
            os.replace(LOG_FILE, LOG_FILE + ".old")
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write("%s  %s\n" % (ts, msg))
    except OSError:
        pass


def save_snapshot(name, html):
    """Saves the last portal HTML page on disk so login issues can be debugged later."""
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(os.path.join(STATE_DIR, name), "w", encoding="utf-8") as f:
            f.write(html)
    except OSError:
        pass


def notify(text):
    """Sends a desktop notification if notify-send is available in a graphical session."""
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return
    try:
        subprocess.run(
            ["notify-send", "-a", "UoM Wi-Fi", "UoM Wi-Fi", text],
            capture_output=True,
            timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def open_browser(url):
    """Opens the portal URL in the default browser if a graphical session is active."""
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return
    try:
        subprocess.Popen(
            ["xdg-open", url],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        pass


def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(state):
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f)


def credentials():
    """Returns (username, password) from secret-tool (Keyring) or fallback 0600 file."""
    # 1. Try Freedesktop Secret Service (GNOME Keyring / KWallet via secret-tool)
    try:
        search = subprocess.run(
            ["secret-tool", "search", "--all", "service", KEYRING_SERVICE],
            capture_output=True,
            text=True,
            timeout=5,
        )
        m = re.search(r"^attribute\.username\s*=\s*(.+)$", search.stdout or "", re.M)
        if m:
            username = m.group(1).strip()
            lookup = subprocess.run(
                ["secret-tool", "lookup", "service", KEYRING_SERVICE, "username", username],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if lookup.returncode == 0 and lookup.stdout:
                password = lookup.stdout[:-1] if lookup.stdout.endswith("\n") else lookup.stdout
                if username and password:
                    return username, password
    except (OSError, subprocess.SubprocessError):
        pass

    # 2. Fallback: user-only (0600) credentials.json
    try:
        with open(CRED_FILE, encoding="utf-8") as f:
            data = json.load(f)
        username = (data.get("username") or "").strip()
        password = data.get("password") or ""
        if username and password:
            return username, password
    except (OSError, ValueError, AttributeError):
        pass

    return None


# ------------------------------------------------------------ network checks

Link = collections.namedtuple("Link", "iface ip dns")
_campus = None
_campus_checked = False


def _domain_matches(domain):
    d = (domain or "").strip().rstrip(".").lower()
    return d == CAMPUS_DOMAIN or d.endswith("." + CAMPUS_DOMAIN)


def _iface_ipv4(iface):
    try:
        out = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "dev", iface],
            capture_output=True,
            text=True,
            timeout=3,
        ).stdout
        m = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)", out)
        return m.group(1) if m else None
    except (OSError, subprocess.SubprocessError):
        return None


def _detect_via_nmcli():
    """Checks NetworkManager active connections for a *.uom.lk DHCP search domain."""
    try:
        devs = subprocess.run(
            ["nmcli", "-t", "-f", "DEVICE,STATE", "device"],
            capture_output=True,
            text=True,
            timeout=4,
        ).stdout.splitlines()
    except (OSError, subprocess.SubprocessError):
        return None

    for line in devs:
        parts = line.split(":", 1)
        if len(parts) != 2 or not parts[1].startswith("connected"):
            continue
        iface = parts[0].strip()
        if not iface or iface == "lo":
            continue
        try:
            info = subprocess.run(
                ["nmcli", "-t", "-f", "IP4.DOMAIN,IP4.DNS,IP4.ADDRESS", "device", "show", iface],
                capture_output=True,
                text=True,
                timeout=4,
            ).stdout.splitlines()
        except (OSError, subprocess.SubprocessError):
            continue

        domains, dns_list, ip = [], [], None
        for entry in info:
            if ":" not in entry:
                continue
            k, v = entry.split(":", 1)
            v = v.strip()
            if k.startswith("IP4.DOMAIN") and v:
                domains.extend(v.split())
            elif k.startswith("IP4.DNS") and v:
                dns_list.append(v)
            elif k.startswith("IP4.ADDRESS") and v and not ip:
                ip = v.split("/", 1)[0]

        if any(_domain_matches(d) for d in domains):
            return Link(iface, ip or _iface_ipv4(iface), dns_list[0] if dns_list else None)
    return None


def _detect_via_resolvectl():
    """Checks systemd-resolved per-link domains for *.uom.lk."""
    try:
        out = subprocess.run(
            ["resolvectl", "domain"],
            capture_output=True,
            text=True,
            timeout=4,
        ).stdout.splitlines()
    except (OSError, subprocess.SubprocessError):
        return None

    for line in out:
        m = re.match(r"^Link\s+\d+\s+\(([^)]+)\):\s*(.+)$", line.strip())
        if not m:
            continue
        iface = m.group(1).strip()
        domains = [d.lstrip("~") for d in m.group(2).split()]
        if any(_domain_matches(d) for d in domains):
            dns = None
            try:
                dns_out = subprocess.run(
                    ["resolvectl", "dns", iface],
                    capture_output=True,
                    text=True,
                    timeout=3,
                ).stdout
                dm = re.search(r"(\d+\.\d+\.\d+\.\d+)", dns_out)
                if dm:
                    dns = dm.group(1)
            except (OSError, subprocess.SubprocessError):
                pass
            return Link(iface, _iface_ipv4(iface), dns)
    return None


def _detect_via_resolv_conf():
    """Fallback: parses /etc/resolv.conf for search/domain *.uom.lk."""
    try:
        with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return None

    matched = False
    dns = None
    for line in lines:
        s = line.strip()
        if s.startswith(("search ", "domain ")):
            if any(_domain_matches(tok) for tok in s.split()[1:]):
                matched = True
        elif s.startswith("nameserver ") and not dns:
            cand = s.split()[1]
            if not cand.startswith("127."):
                dns = cand

    if not matched:
        return None

    # Pick first active non-loopback interface with an IPv4 address
    try:
        for iface in sorted(os.listdir("/sys/class/net")):
            if iface == "lo":
                continue
            state_path = os.path.join("/sys/class/net", iface, "operstate")
            if os.path.exists(state_path):
                with open(state_path, encoding="utf-8") as sf:
                    if sf.read().strip() != "up":
                        continue
            ip = _iface_ipv4(iface)
            if ip:
                return Link(iface, ip, dns)
    except OSError:
        pass
    return Link("", None, dns)


def campus_link():
    """Returns Link(iface, ip, dns) when connected to a *.uom.lk network, else None."""
    global _campus, _campus_checked
    if not _campus_checked:
        _campus = _detect_via_nmcli() or _detect_via_resolvectl() or _detect_via_resolv_conf()
        _campus_checked = True
    return _campus


def on_campus():
    return campus_link() is not None


def _skip_name(msg, pos):
    while pos < len(msg) and msg[pos] and msg[pos] < 0xC0:
        pos += msg[pos] + 1
    return pos + (2 if pos < len(msg) and msg[pos] else 1)


def dns_lookup(name, link):
    """Resolves name via system DNS, falling back to direct UDP query to campus DNS."""
    try:
        infos = socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)
        if infos:
            return infos[0][4][0]
    except socket.gaierror:
        pass

    if not link or not link.dns:
        raise OSError("cannot resolve %s" % name)

    question = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\1\0\1"
    query = struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0) + question
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        if link.ip:
            s.bind((link.ip, 0))
        s.settimeout(2)
        s.sendto(query, (link.dns, 53))
        reply = s.recv(4096)
    if reply[:2] != query[:2]:
        raise OSError("bad DNS reply for %s" % name)
    pos = 12 + len(question)
    for _ in range(struct.unpack(">H", reply[6:8])[0]):
        pos = _skip_name(reply, pos)
        rtype, _, _, length = struct.unpack(">HHIH", reply[pos : pos + 10])
        pos += 10
        if rtype == 1 and length == 4:
            return socket.inet_ntoa(reply[pos : pos + 4])
        pos += length
    raise OSError("campus DNS server has no A record for %s" % name)


def _connect(host, port, timeout):
    """Opens a TCP socket, binding to the campus interface's source IP when on campus."""
    link = campus_link()
    if not link or host in TEST_HOSTS:
        return socket.create_connection((host, port), timeout)
    try:
        ip = str(ipaddress.IPv4Address(host))
    except ValueError:
        ip = dns_lookup(host, link)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if link.ip:
            sock.bind((link.ip, 0))
        sock.settimeout(timeout)
        sock.connect((ip, port))
    except OSError:
        sock.close()
        raise
    return sock


class _HTTPConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = _connect(self.host, self.port, self.timeout)


class _HTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        self.sock = self._context.wrap_socket(
            _connect(self.host, self.port, self.timeout),
            server_hostname=self.host,
        )


class _HTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_HTTPConnection, req)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self):
        super().__init__(context=_PORTAL_TLS)

    def https_open(self, req):
        return self.do_open(_HTTPSConnection, req, context=_PORTAL_TLS)


def trusted_portal(url):
    """True only for a *.uom.lk address while on the campus network."""
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    if host in TEST_HOSTS:
        return True
    return on_campus() and (host == CAMPUS_DOMAIN or host.endswith("." + CAMPUS_DOMAIN))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def probe():
    """Checks whether internet access is currently unrestricted.

    Returns ("online" | "portal" | "offline", detail_string).
    """
    opener = urllib.request.build_opener(_NoRedirect, _HTTPHandler())
    req = urllib.request.Request(CHECK_URL, headers={"User-Agent": UA, "Cache-Control": "no-cache"})
    try:
        with opener.open(req, timeout=4) as resp:
            status = getattr(resp, "status", 200)
            body = resp.read(65536).decode("utf-8", "replace")
        if status == 204:
            return "online", ""
        if re.search(r"<title>\s*Success\s*</title>", body, re.I):
            return "online", ""
        if body.strip() in ("NetworkManager is online", "Microsoft Connect Test"):
            return "online", ""
        return "portal", "connectivity check page was replaced"
    except urllib.error.HTTPError as e:
        if 300 <= e.code < 400:
            return "portal", "redirected to %s" % e.headers.get("Location", "?")
        return "portal", "HTTP %s from connectivity check" % e.code
    except (urllib.error.URLError, OSError) as e:
        return "offline", str(getattr(e, "reason", e))


# --------------------------------------------------------------- page parsing

class PageParser(HTMLParser):
    """Collects forms (with their fields) and onward links (frames, meta refresh)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms, self.links = [], []
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v if v is not None else "") for k, v in attrs}
        if tag == "form":
            self._form = {
                "action": a.get("action", ""),
                "method": (a.get("method") or "get").lower(),
                "fields": [],
            }
            self.forms.append(self._form)
        elif tag in ("input", "button") and self._form is not None:
            self._form["fields"].append(dict(a, tag=tag))
        elif tag in ("frame", "iframe") and a.get("src"):
            self.links.append(a["src"])
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            m = re.search(r"url\s*=\s*['\"]?([^'\"\s]+)", a.get("content", ""), re.I)
            if m:
                self.links.append(m.group(1))

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def field_type(field):
    return (field.get("type") or ("submit" if field["tag"] == "button" else "text")).lower()


def fill_form(fields, username, password):
    """Builds the POST/GET parameters a browser would send after typing in credentials."""
    texts = [f for f in fields if f.get("name") and field_type(f) in ("text", "email", "tel", "number")]
    named = [f for f in texts if re.search(r"user|login|uname|mail|account|uid|name|id$", f["name"], re.I)]
    user_field = (named or texts or [None])[0]

    data, clicked = [], False
    for f in fields:
        name, kind = f.get("name"), field_type(f)
        if not name:
            continue
        if kind == "password":
            data.append((name, password))
        elif f is user_field:
            data.append((name, username))
        elif kind in ("submit", "image"):
            if not clicked:  # a browser sends only the button that was pressed
                data.append((name, f.get("value", "")))
                clicked = True
        elif kind == "checkbox" or (kind == "radio" and "checked" in f):
            data.append((name, f.get("value") or "on"))  # e.g. "I accept the terms"
        elif kind not in ("radio", "button", "reset", "file"):
            data.append((name, f.get("value", "")))
    # The Cisco login page's Submit button runs JavaScript that sets buttonClicked=4.
    return [(n, "4" if n == "buttonClicked" else v) for n, v in data]


# ---------------------------------------------------------------------- login

def _request(opener, url, data=None, referer=None):
    headers = {"User-Agent": UA}
    if referer:
        parts = urllib.parse.urlsplit(referer)
        headers.update(Referer=referer, Origin="%s://%s" % (parts.scheme, parts.netloc))
    if data is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        data = urllib.parse.urlencode(data).encode()
    with opener.open(urllib.request.Request(url, data=data, headers=headers), timeout=10) as resp:
        return resp.geturl(), resp.status, resp.read(262144).decode("utf-8", "replace")


_LOGIN_ERROR = re.compile(r"""name=["']?err_flag["']?[^>]*value=["']?1\b""", re.I)


def submit(opener, page_url, form, username, password):
    action = urllib.parse.urljoin(page_url, form["action"] or page_url)
    if not trusted_portal(action):
        log("The login form sends to %s, which isn't the UoM portal; not sending the password." % action)
        return "no-form"
    data = fill_form(form["fields"], username, password)
    log("Submitting the login form to %s (fields: %s)" % (action, ", ".join(n for n, _ in data)))
    if form["method"] == "post":
        _, status, html = _request(opener, action, data, referer=page_url)
    else:
        sep = "&" if "?" in action else "?"
        _, status, html = _request(
            opener,
            action.split("#")[0] + sep + urllib.parse.urlencode(data),
            referer=page_url,
        )
    save_snapshot("portal-response.html", html)
    if _LOGIN_ERROR.search(html):  # Cisco WLC returns err_flag=1 on bad credentials
        log("The portal says the username or password is wrong.")
        return "rejected"
    log("Portal answered HTTP %s" % status)
    return "sent"


def login(start_url, username, password):
    """Finds the login form (following frames/redirects) and submits it.

    Returns "sent", "rejected" (wrong username/password), "unreachable", or "no-form".
    """
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(CookieJar()),
        _HTTPHandler(),
        _HTTPSHandler(),
    )
    url = start_url
    for _hop in range(4):
        if not trusted_portal(url):
            log("Ended up at %s, which isn't the UoM portal; stopping." % url)
            return "no-form"
        try:
            url, _, html = _request(opener, url)
        except (urllib.error.URLError, OSError) as e:
            log("Can't reach the login page yet (%s); will try again shortly." % getattr(e, "reason", e))
            return "unreachable"

        save_snapshot("portal-page.html", html)
        page = PageParser()
        page.feed(html)
        form = next((f for f in page.forms if any(field_type(x) == "password" for x in f["fields"])), None)
        if form and trusted_portal(url):
            try:
                return submit(opener, url, form, username, password)
            except (urllib.error.URLError, OSError) as e:
                log("Sending the login failed (%s); will try again shortly." % getattr(e, "reason", e))
                return "unreachable"
        if not page.links:
            break
        url = urllib.parse.urljoin(url, page.links[0])
    log("No login form found on %s (saved snapshot to %s)." % (url, os.path.join(STATE_DIR, "portal-page.html")))
    return "no-form"


# ----------------------------------------------------------------------- main

def main():
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(STATE_DIR, exist_ok=True)
    lock = open(os.path.join(STATE_DIR, ".lock"), "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        log("Another check is already running.", quiet=True)
        return 0

    # Right after waking, Wi-Fi may still be negotiating DHCP: check for up to ~20 s on campus.
    status, detail = "offline", ""
    for attempt in range(10):
        status, detail = probe()
        if status != "offline" or not on_campus():
            break
        if attempt < 9:
            time.sleep(2)

    if status == "online":
        log("Internet is working; nothing to do.", quiet=True)
        return 0
    if not on_campus() and not TEST_HOSTS:
        log("No internet (%s), but this isn't the UoM network; leaving it alone." % detail, quiet=True)
        return 0

    state = load_state()
    if not FORCE and time.time() - state.get("last_failure", 0) < FAIL_BACKOFF:
        log("The last login was rejected less than 10 minutes ago; waiting before trying again.", quiet=True)
        return 0

    creds = credentials()
    if not creds:
        log('No UoM username/password saved. Run "./setup.sh" to add them.')
        return 1

    log("No internet on the UoM network (%s); logging in as %s" % (detail, creds[0]))
    result = "unreachable"
    for attempt in range(3):  # a just-woken Wi-Fi interface can drop the first try
        result = login(PORTAL_URL, *creds)
        if result != "unreachable":
            break
        if attempt < 2:
            time.sleep(2)

    if result == "unreachable":
        return 0  # network isn't ready yet; the next trigger will retry
    if result == "sent":
        for _ in range(8):
            time.sleep(2)
            if probe()[0] == "online":
                log("Logged in. Internet is working.")
                notify("Logged in to UoM Wi-Fi automatically.")
                if state.pop("last_failure", None) is not None:
                    save_state(state)
                return 0

    first_failure = "last_failure" not in state
    state["last_failure"] = time.time()
    save_state(state)
    log("Automatic login didn't get the internet working.")
    if first_failure and not FORCE:  # don't nag again every 10 minutes
        if result == "rejected":
            notify("UoM Wi-Fi didn't accept your username/password. Run setup.sh again to fix it.")
        else:
            notify("Automatic login didn't work. Please log in on the page that just opened.")
        open_browser(PORTAL_URL)
    return 1


if __name__ == "__main__":
    sys.exit(main())
