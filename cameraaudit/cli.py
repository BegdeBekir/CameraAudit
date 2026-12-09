"""CameraAudit — IP cameras, NVRs and DVRs on the internal network, without credentials.

Cameras sit on the same flat networks as workstations far too often, run firmware nobody updates and stream
without a password. CameraAudit identifies them (Hikvision, Dahua, XiongMai, Axis, Hanwha, Uniview, Vivotek,
Reolink, Milestone, ...), then checks what anyone can get: RTSP streams that DESCRIBE without credentials,
snapshot URLs that return a JPEG, ONVIF with authentication turned off (device information, user list), Basic
authentication on RTSP, the XiongMai DVRIP service, and Hikvision firmware older than the CVE-2021-36260 fix."""
from __future__ import annotations

import asyncio
import html
import json
import re
import socket
import time
import uuid

from . import __version__
from . import _core as core
from . import _http as http

VENDORS = [("Hikvision", r"Hikvision|App-webs/|DNVRS-Webs|DVRDVS-Webs|/doc/page/login\.asp"),
           ("Dahua", r"Dahua|/RPC2_Login|DH_WEB|dhvideowhmode"),
           ("XiongMai NetSurveillance", r"uc-httpd|NETSurveillance|XMEye"),
           ("Axis", r"\bAXIS\b|axis-cgi|/axis-media/"),
           ("Hanwha / Samsung Wisenet", r"Wisenet|Samsung Techwin|Hanwha"),
           ("Uniview", r"Uniview|uniview"),
           ("Vivotek", r"VIVOTEK"),
           ("Reolink", r"Reolink"),
           ("Foscam", r"Foscam|IPCam Client"),
           ("Milestone XProtect", r"Milestone|XProtect"),
           ("UniFi Protect", r"UniFi Protect"),
           ("Avigilon", r"Avigilon")]
RTSP_PATHS = ["/Streaming/Channels/101", "/cam/realmonitor?channel=1&subtype=0", "/live", "/live.sdp", "/stream1", "/h264",
              "/axis-media/media.amp", "/videoMain", "/11", "/onvif1", "/MediaInput/h264", "/live/ch00_0", "/ch01.264", "/"]
SNAPSHOTS = ["/ISAPI/Streaming/channels/101/picture", "/onvif-http/snapshot", "/cgi-bin/snapshot.cgi", "/snapshot.jpg",
             "/snap.jpg", "/axis-cgi/jpg/image.cgi", "/cgi-bin/api.cgi?cmd=Snap&channel=0", "/image.jpg", "/tmpfs/auto.jpg"]
ONVIF = ('<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body '
         'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">'
         '<%s xmlns="http://www.onvif.org/ver10/device/wsdl"/></s:Body></s:Envelope>')
HIK_FIX_BUILD = 210628        # CVE-2021-36260: Hikvision firmware with a build date before 2021-06-28


# --------------------------------------------------------------------------- RTSP

def rtsp(host: str, port: int, method: str, path: str, cseq: int, timeout: float) -> tuple[int, dict, bytes] | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            req = "%s rtsp://%s:%d%s RTSP/1.0\r\nCSeq: %d\r\nUser-Agent: LibVLC/3.0.20\r\n%s\r\n" % (
                method, host, port, path, cseq, "Accept: application/sdp\r\n" if method == "DESCRIBE" else "")
            s.sendall(req.encode())
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 16384:
                ch = s.recv(4096)
                if not ch:
                    break
                data += ch
            head, _, body = data.partition(b"\r\n\r\n")
            lines = head.decode("latin-1", "replace").split("\r\n")
            if not lines[0].startswith("RTSP/"):
                return None
            hdrs = {}
            for ln in lines[1:]:
                k, _, v = ln.partition(":")
                hdrs.setdefault(k.strip().lower(), []).append(v.strip())
            n = int((hdrs.get("content-length") or ["0"])[0] or 0)
            while len(body) < min(n, 16384):
                ch = s.recv(4096)
                if not ch:
                    break
                body += ch
            return int(lines[0].split()[1]), hdrs, body
    except (OSError, ValueError, IndexError):
        return None


def rtsp_probe(host: str, port: int, timeout: float, paths: list) -> dict | None:
    opt = rtsp(host, port, "OPTIONS", "/", 1, timeout)
    if not opt:
        return None
    out = {"server": (opt[1].get("server") or [""])[0], "open": [], "auth": {}}
    for i, p in enumerate(paths):
        r = rtsp(host, port, "DESCRIBE", p, i + 2, timeout)
        if not r:
            continue
        code, hdrs, body = r
        if code == 200 and (b"m=video" in body or b"m=audio" in body):
            out["open"].append(p)
        elif code == 401:
            for v in hdrs.get("www-authenticate", []):
                out["auth"].setdefault(v.split(" ", 1)[0], []).append(p)
    return out


# --------------------------------------------------------------------------- HTTP / ONVIF

def get(host: str, port: int, path: str, timeout: float, **kw):
    try:
        return http.request(host, port, path, timeout=timeout, tls=port in (443, 8443), **kw)
    except (OSError, ValueError):
        return None


def vendor_of(r) -> str:
    blob = " ".join([r.header("server"), r.header("www-authenticate"), r.text[:6000]])
    for name, rx in VENDORS:
        if re.search(rx, blob):
            return name
    return ""


def tag(xml: str, name: str) -> str:
    m = re.search(r"<(?:\w+:)?%s>([^<]*)</(?:\w+:)?%s>" % (name, name), xml)
    return html.unescape(m.group(1)).strip() if m else ""


MEDIA_NS = "http://www.onvif.org/ver10/media/wsdl"
STREAM_URI = ('<GetStreamUri xmlns="%s"><StreamSetup><Stream xmlns="http://www.onvif.org/ver10/schema">RTP-Unicast</Stream>'
              '<Transport xmlns="http://www.onvif.org/ver10/schema"><Protocol>RTSP</Protocol></Transport></StreamSetup>'
              '<ProfileToken>%s</ProfileToken></GetStreamUri>')
WSD_PROBE = ('<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
             'xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
             'xmlns:dn="http://www.onvif.org/ver10/network/wsdl"><e:Header><w:MessageID>uuid:%s</w:MessageID>'
             '<w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>'
             '<w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>'
             '<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>')


def ws_discover(wait: float = 3.0, group: str = "239.255.255.250", port: int = 3702) -> list[dict]:
    """WS-Discovery Probe for ONVIF devices on the local segment (UDP multicast 3702) -> [{host, xaddrs, scopes}]."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    s.settimeout(0.5)
    out: dict = {}
    try:
        s.sendto((WSD_PROBE % uuid.uuid4()).encode(), (group, port))
        end = time.monotonic() + wait
        while time.monotonic() < end:
            try:
                data, addr = s.recvfrom(65535)
            except socket.timeout:
                continue
            text = data.decode("utf-8", "replace")
            if "ProbeMatch" not in text:
                continue
            xaddrs = tag(text, "XAddrs").split()
            scopes = tag(text, "Scopes").split()
            e = out.setdefault(addr[0], {"host": addr[0], "xaddrs": [], "scopes": []})
            e["xaddrs"] += [x for x in xaddrs if x not in e["xaddrs"]]
            e["scopes"] += [x for x in scopes if x not in e["scopes"]]
    except OSError as e:
        core.debug("ws-discovery: %s" % e)
    finally:
        s.close()
    return list(out.values())


def onvif_media(host: str, port: int, timeout: float, max_profiles: int = 4) -> tuple[list, list]:
    """(profiles, stream URIs) from the ONVIF media service, when it answers without authentication."""
    for path in ("/onvif/media_service", "/onvif/Media", "/onvif/media"):
        prof = onvif(host, port, "GetProfiles", timeout, path, MEDIA_NS)
        if prof:
            break
    else:
        return [], []
    tokens = re.findall(r"<(?:\w+:)?Profiles[^>]*\btoken=\"([^\"]+)\"", prof)
    names = re.findall(r"<(?:\w+:)?Profiles[^>]*>\s*<(?:\w+:)?Name>([^<]*)<", prof)
    uris = []
    for tok in tokens[:max_profiles]:
        r = onvif(host, port, "", timeout, path, MEDIA_NS, body=STREAM_URI % (MEDIA_NS, html.escape(tok)))
        u = tag(r, "Uri") if r else ""
        if u and u not in uris:
            uris.append(u)
    return [n or t for n, t in zip(names + [""] * len(tokens), tokens)], uris


def onvif(host: str, port: int, call: str, timeout: float, path: str = "/onvif/device_service",
          ns: str = "http://www.onvif.org/ver10/device/wsdl", body: str = ""):
    env = ONVIF.replace("<%s xmlns=\"http://www.onvif.org/ver10/device/wsdl\"/>", body or '<%s xmlns="%s"/>' % (call, ns))
    try:
        r = http.request(host, port, path, "POST", {"Content-Type": "application/soap+xml; charset=utf-8"},
                         env.encode(), tls=port in (443, 8443), timeout=timeout)
    except (OSError, ValueError):
        return None
    if r.status != 200 or "Envelope" not in r.text or "Fault" in r.text:
        return None
    return r.text


def axis_info(host: str, port: int, timeout: float) -> dict:
    try:
        r = http.request(host, port, "/axis-cgi/basicdeviceinfo.cgi", "POST", {"Content-Type": "application/json"},
                         b'{"apiVersion":"1.0","method":"getAllUnrestrictedProperties"}', tls=port in (443, 8443), timeout=timeout)
        p = json.loads(r.text)["data"]["propertyList"]
        return {"model": p.get("ProdNbr", ""), "firmware": p.get("Version", "")}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def web_probe(host: str, port: int, args) -> dict | None:
    t = args.timeout
    root = get(host, port, "/", t)
    if not root:
        return None
    row = {"host": host, "port": port, "service": "web", "vendor": vendor_of(root), "model": "", "firmware": "", "onvif": "",
           "users": [], "snapshots": [], "server": root.header("server")}
    info = onvif(host, port, "GetDeviceInformation", t) if not args.no_onvif else None
    if info:
        row["onvif"] = "device information without authentication"
        row["model"] = " ".join(x for x in (tag(info, "Manufacturer"), tag(info, "Model")) if x)
        row["firmware"] = tag(info, "FirmwareVersion")
        row["vendor"] = row["vendor"] or tag(info, "Manufacturer").title()
        users = onvif(host, port, "GetUsers", t)
        if users:
            row["users"] = ["%s (%s)" % (u, lvl) for u, lvl in re.findall(
                r"<(?:\w+:)?Username>([^<]*)</(?:\w+:)?Username>\s*(?:<(?:\w+:)?Password>[^<]*</(?:\w+:)?Password>)?\s*<(?:\w+:)?UserLevel>([^<]*)<", users)]
            row["onvif"] = "authentication off: device information and user list readable"
        profiles, streams = onvif_media(host, port, t)
        row["profiles"], row["streams"] = profiles, streams
        if streams:
            row["onvif"] += "; %d media profile(s), stream URI(s) readable" % len(profiles)
    if row["vendor"] == "Axis" and not row["firmware"]:
        a = axis_info(host, port, t)
        row["model"], row["firmware"] = a.get("model", ""), a.get("firmware", "")
    if not row["vendor"] and not row["onvif"]:
        return None
    if not args.no_snapshot:
        for p in SNAPSHOTS:
            r = get(host, port, p, t, limit=4096)
            if r and r.status == 200 and (r.header("content-type").startswith("image/") or r.body[:3] == b"\xff\xd8\xff"):
                row["snapshots"].append(p)
    return row


def probe(host: str, args) -> list:
    rows = []
    for port in args.http_ports:
        w = web_probe(host, port, args)
        if w:
            rows.append(w)
    if not args.no_rtsp:
        for port in args.rtsp_ports:
            r = rtsp_probe(host, port, args.timeout, args.paths or RTSP_PATHS)
            if r:
                rows.append({"host": host, "port": port, "service": "rtsp", "vendor": "", "server": r["server"], "open": r["open"],
                             "auth": r["auth"]})
    for port in (34567,):
        try:
            socket.create_connection((host, port), timeout=min(args.timeout, 3)).close()
            rows.append({"host": host, "port": port, "service": "dvrip", "vendor": "XiongMai NetSurveillance", "server": "DVRIP"})
        except OSError:
            pass
    return rows


def hik_build(fw: str) -> int | None:
    m = re.search(r"build\s*(\d{6})", fw or "", re.I)
    return int(m.group(1)) if m else None


def findings(rows: list) -> list[core.Finding]:
    out = []
    for r in rows:
        h, p = r["host"], r["port"]
        if r["service"] == "rtsp":
            if r["open"]:
                urls = ["rtsp://%s:%d%s" % (h, p, x) for x in r["open"]]
                out.append(core.Finding(h, p, "camera-rtsp-noauth", "RTSP stream readable without a password", "high",
                                        "DESCRIBE without credentials returned the stream description for %s%s. Anyone on the "
                                        "network can watch it (ffplay / VLC)." % (", ".join(urls), " (%s)" % r["server"] if r["server"] else ""),
                                        {"urls": urls, "server": r["server"]},
                                        "Require authentication for RTSP on the camera / NVR and put cameras in a separate VLAN "
                                        "reachable only from the video management system."))
            if "Basic" in r["auth"]:
                out.append(core.Finding(h, p, "camera-rtsp-basic", "RTSP accepts Basic authentication", "medium",
                                        "The RTSP server asks for Basic credentials (%s): every client sends the camera password "
                                        "base64-encoded in clear text, readable by anyone on the path." % ", ".join(r["auth"]["Basic"][:3]),
                                        {"paths": r["auth"]["Basic"], "server": r["server"]},
                                        "Switch RTSP authentication to Digest (Hikvision: 'digest' only; Dahua: disable "
                                        "'basic' in the security settings)."))
        elif r["service"] == "web":
            ident = (r["model"] if r["vendor"] and r["vendor"].split()[0].lower() in r["model"].lower()
                     else " ".join(x for x in (r["vendor"], r["model"]) if x)) or "camera"
            if r["users"]:
                out.append(core.Finding(h, p, "camera-onvif-noauth", "ONVIF authentication is off on %s" % ident, "critical",
                                        "ONVIF GetUsers answers without credentials and lists %s. With authentication off, every "
                                        "ONVIF call works anonymously — including CreateUsers and SetUser (an attacker adds an "
                                        "administrator) and GetStreamUri." % ", ".join(r["users"]),
                                        {"users": r["users"], "model": r["model"], "firmware": r["firmware"],
                                         "profiles": r.get("profiles", []), "streams": r.get("streams", [])},
                                        "Turn ONVIF authentication on (Hikvision: Network > Integration Protocol > ONVIF, "
                                        "authentication 'Digest&ws-username token'), and use a dedicated ONVIF user."))
            elif r["onvif"]:
                out.append(core.Finding(h, p, "camera-onvif-info", "ONVIF device information without authentication on %s" % ident, "medium",
                                        "ONVIF GetDeviceInformation answers anonymously: %s, firmware %s. This call should need "
                                        "credentials; the device may answer other ONVIF calls without them as well." % (r["model"], r["firmware"]),
                                        {"model": r["model"], "firmware": r["firmware"], "streams": r.get("streams", [])},
                                        "Enable ONVIF authentication (digest / WS-UsernameToken)."))
            if r["snapshots"]:
                out.append(core.Finding(h, p, "camera-snapshot-noauth", "Camera snapshot URL returns an image without a password", "high",
                                        "%s returned a JPEG without credentials: the live picture is visible to anyone." % ", ".join(r["snapshots"]),
                                        {"paths": r["snapshots"]}, "Require authentication on the snapshot / picture API."))
            b = hik_build(r["firmware"]) if r["vendor"] == "Hikvision" or "HIKVISION" in r["model"].upper() else None
            if b and b < HIK_FIX_BUILD:
                out.append(core.Finding(h, p, "camera-hikvision-cve-2021-36260", "Hikvision firmware %s predates the CVE-2021-36260 fix" % r["firmware"], "high",
                                        "Hikvision cameras and NVRs with firmware built before 28 June 2021 (build 210628) carry an "
                                        "unauthenticated command injection in the web server (exploited by botnets). This device "
                                        "reports %s." % r["firmware"], {"firmware": r["firmware"], "model": r["model"]},
                                        "Install the current firmware for the model from Hikvision; check the model's advisory list."))
            out.append(core.Finding(h, p, "camera-exposed", "%s web interface reachable" % ident, "low",
                                    "A camera / video recorder interface answers on the internal network (%s%s). Cameras rarely get "
                                    "updates and are a favourite foothold for botnets; they belong in an isolated VLAN." % (
                                        r["server"] or "no server header", ", firmware " + r["firmware"] if r["firmware"] else ""),
                                    {"vendor": r["vendor"], "model": r["model"], "firmware": r["firmware"]},
                                    "Move cameras and recorders to a dedicated VLAN; allow only the VMS / NVR to reach them."))
        elif r["service"] == "dvrip":
            out.append(core.Finding(h, p, "camera-xiongmai-dvrip", "XiongMai DVRIP service (34567) reachable", "medium",
                                    "The NetSurveillance / XMEye DVRIP port is open. XiongMai-based DVRs and cameras ship hard-coded "
                                    "and default accounts and unpatched firmware (Mirai and its successors spread through them).",
                                    {"port": 34567}, "Replace the device or isolate it; block 34567 / 9527 / 23 from other networks."))
    return out


async def run(args) -> int:
    args.http_ports = core.parse_ports(args.http) if args.http else [80, 8000, 8080, 443]
    args.rtsp_ports = core.parse_ports(args.rtsp) if args.rtsp else [554, 8554]
    discovered = []
    if args.discover:
        discovered = await asyncio.to_thread(ws_discover, args.discover_wait)
        core.info("cameraaudit: WS-Discovery: %d ONVIF device(s) answered" % len(discovered), args.quiet)
    targets = core.build_targets(args, services=("rtsp", "http", "https", "onvif"), ports=(554, 8554, 80, 8000, 34567)) \
        if (args.targets or args.input_list or args.from_results) else []
    hosts = list(dict.fromkeys([t.host for t in targets] + [d["host"] for d in discovered]))
    for d in discovered:
        for x in d["xaddrs"]:
            m = re.match(r"https?://[^/:]+:(\d+)/", x)
            if m and int(m.group(1)) not in args.http_ports:
                args.http_ports.append(int(m.group(1)))
    report = core.Report("cameraaudit", __version__, targets=len(hosts))
    core.info("cameraaudit: %d host(s)" % len(hosts), args.quiet)
    found = await core.run_all(hosts, lambda h: asyncio.to_thread(probe, h, args), args.concurrency, args.rate, not args.quiet, "hosts")
    rows = [r for rs in found if rs for r in rs]
    report.findings = findings(rows)
    for r in rows:
        if r["service"] == "rtsp":
            r["detail"] = "open: %s" % ", ".join(r["open"]) if r["open"] else "auth: %s" % ", ".join(sorted(r["auth"])) if r["auth"] else "no stream found"
        elif r["service"] == "web":
            r["detail"] = "; ".join(x for x in (r["onvif"], "snapshot: " + ", ".join(r["snapshots"]) if r["snapshots"] else "",
                                                 "streams: " + ", ".join(r.get("streams", [])[:2]) if r.get("streams") else "") if x)
        else:
            r["detail"] = "port open"
    for d in discovered:
        scopes = [x.rsplit("/", 1)[-1] for x in d["scopes"] if "/name/" in x or "/hardware/" in x]
        rows.append({"host": d["host"], "port": 3702, "service": "ws-discovery", "vendor": "", "model": " ".join(scopes)[:60],
                     "firmware": "", "detail": "XAddrs: " + ", ".join(d["xaddrs"])})
    report.results = rows
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("service", "SERVICE"), ("vendor", "VENDOR"), ("model", "MODEL"), ("firmware", "FIRMWARE"),
           ("detail", "DETAIL")]


def parser():
    p = core.base_parser("cameraaudit", "Find IP cameras, NVRs and DVRs and what they give away without credentials: open RTSP "
                         "streams and snapshots, ONVIF without authentication, Basic auth on RTSP, XiongMai DVRIP and old "
                         "Hikvision firmware.", __version__,
                         epilog="examples:\n  cameraaudit 10.0.30.0/24\n  cameraaudit --from portprobe.json -o cameras.json\n"
                                "  cameraaudit 10.0.30.15 --rtsp 554,10554 --path /live/main")
    g = p.add_argument_group("checks")
    g.add_argument("--http", help="web / ONVIF ports (default 80,8000,8080,443)")
    g.add_argument("--rtsp", help="RTSP ports (default 554,8554)")
    g.add_argument("--path", dest="paths", action="append", help="RTSP path to try (repeatable; replaces the built-in list)")
    g.add_argument("--no-rtsp", action="store_true", help="skip RTSP")
    g.add_argument("--no-onvif", action="store_true", help="skip the ONVIF calls")
    g.add_argument("--no-snapshot", action="store_true", help="do not request snapshot URLs")
    g.add_argument("--discover", action="store_true", help="also find ONVIF devices on the local segment with a WS-Discovery "
                   "multicast probe (UDP 3702)")
    g.add_argument("--discover-wait", type=float, default=3.0, help="seconds to collect WS-Discovery answers (default %(default)s)")
    p.set_defaults(concurrency=32, timeout=4.0, no_targets_ok=lambda a: bool(a.discover))
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
