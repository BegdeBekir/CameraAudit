import argparse
import socket
import threading

from cameraaudit import _http as http
from cameraaudit import cli

SDP = b"v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=Session\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n"


def rtsp_server(open_paths=("/live",), basic=("/cam/realmonitor",), digest=()):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    seen = []

    def handle(c):
        with c:
            data = b""
            while b"\r\n\r\n" not in data:
                ch = c.recv(4096)
                if not ch:
                    return
                data += ch
            first = data.split(b"\r\n")[0].decode()
            method, url = first.split()[:2]
            path = "/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/"
            seen.append((method, path))
            cseq = [ln.split(b":")[1].strip() for ln in data.split(b"\r\n") if ln.lower().startswith(b"cseq")][0]
            if method == "OPTIONS":
                c.sendall(b"RTSP/1.0 200 OK\r\nCSeq: %s\r\nServer: Dahua Rtsp Server\r\nPublic: DESCRIBE\r\n\r\n" % cseq)
            elif any(path.startswith(p) for p in open_paths):
                c.sendall(b"RTSP/1.0 200 OK\r\nCSeq: %s\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n" % (cseq, len(SDP)) + SDP)
            elif any(path.startswith(p) for p in basic):
                c.sendall(b'RTSP/1.0 401 Unauthorized\r\nCSeq: %s\r\nWWW-Authenticate: Basic realm="cam"\r\n\r\n' % cseq)
            elif any(path.startswith(p) for p in digest):
                c.sendall(b'RTSP/1.0 401 Unauthorized\r\nCSeq: %s\r\nWWW-Authenticate: Digest realm="cam", nonce="1"\r\n\r\n' % cseq)
            else:
                c.sendall(b"RTSP/1.0 404 Not Found\r\nCSeq: %s\r\n\r\n" % cseq)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1], seen


def test_rtsp_probe():
    port, seen = rtsp_server(digest=("/Streaming",))
    r = cli.rtsp_probe("127.0.0.1", port, 2, cli.RTSP_PATHS)
    assert r["server"] == "Dahua Rtsp Server"
    assert r["open"] == ["/live", "/live.sdp", "/live/ch00_0"]
    assert r["auth"]["Basic"] == ["/cam/realmonitor?channel=1&subtype=0"] and r["auth"]["Digest"] == ["/Streaming/Channels/101"]
    assert {m for m, _ in seen} == {"OPTIONS", "DESCRIBE"}                 # never SETUP / PLAY


def test_rtsp_200_without_sdp_is_not_open():
    port, _ = rtsp_server(open_paths=())
    assert cli.rtsp_probe("127.0.0.1", port, 2, ["/x"])["open"] == []


def test_not_rtsp():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def h():
        c, _ = srv.accept()
        c.recv(100)
        c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        c.close()
    threading.Thread(target=h, daemon=True).start()
    assert cli.rtsp_probe("127.0.0.1", srv.getsockname()[1], 2, ["/"]) is None


def resp(status=200, headers=(), body=b""):
    return http.Response(status, "", [(k.lower(), v) for k, v in headers], body if isinstance(body, bytes) else body.encode())


def test_vendor_detection():
    assert cli.vendor_of(resp(headers=[("Server", "App-webs/")])) == "Hikvision"
    assert cli.vendor_of(resp(body="<title>NETSurveillance WEB</title>")) == "XiongMai NetSurveillance"
    assert cli.vendor_of(resp(body="<script src='/axis-cgi/x.js'>")) == "Axis"
    assert cli.vendor_of(resp(headers=[("Server", "nginx")], body="<title>Intranet</title>")) == ""


USERS = ("<env:Envelope><env:Body><tds:GetUsersResponse><tds:User><tt:Username>admin</tt:Username><tt:UserLevel>Administrator"
         "</tt:UserLevel></tds:User><tds:User><tt:Username>viewer</tt:Username><tt:UserLevel>User</tt:UserLevel></tds:User>"
         "</tds:GetUsersResponse></env:Body></env:Envelope>")
INFO = ("<env:Envelope><env:Body><tds:GetDeviceInformationResponse><tds:Manufacturer>Dahua</tds:Manufacturer><tds:Model>"
        "IPC-HFW2431S</tds:Model><tds:FirmwareVersion>2.800.0000000.10.R</tds:FirmwareVersion></tds:GetDeviceInformationResponse>"
        "</env:Body></env:Envelope>")


def args(**kw):
    a = argparse.Namespace(timeout=1, no_onvif=False, no_snapshot=False)
    a.__dict__.update(kw)
    return a


def test_web_probe_onvif_off(monkeypatch):
    def req(host, port, path="/", method="GET", headers=None, body=b"", **kw):
        if path == "/":
            return resp(body="<title>WEB SERVICE</title><script src='/RPC2_Login'>")
        if path == "/onvif/device_service":
            return resp(body=INFO if b"GetDeviceInformation" in body else USERS)
        if path == "/cgi-bin/snapshot.cgi":
            return resp(headers=[("Content-Type", "image/jpeg")], body=b"\xff\xd8\xff\xe0")
        return resp(404)
    monkeypatch.setattr(cli.http, "request", req)
    r = cli.web_probe("10.0.0.9", 80, args())
    assert r["vendor"] == "Dahua" and r["model"] == "Dahua IPC-HFW2431S" and r["users"] == ["admin (Administrator)", "viewer (User)"]
    assert r["snapshots"] == ["/cgi-bin/snapshot.cgi"]
    f = {x.check: x for x in cli.findings([r])}
    assert set(f) == {"camera-onvif-noauth", "camera-snapshot-noauth", "camera-exposed"}
    assert f["camera-onvif-noauth"].severity == "critical"


def test_web_probe_onvif_protected_axis(monkeypatch):
    def req(host, port, path="/", method="GET", headers=None, body=b"", **kw):
        if path == "/":
            return resp(body="<html><title>AXIS</title></html>")
        if path == "/onvif/device_service":
            return resp(400, body="<env:Envelope><env:Body><env:Fault>NotAuthorized</env:Fault></env:Body></env:Envelope>")
        if path == "/axis-cgi/basicdeviceinfo.cgi":
            return resp(body='{"apiVersion":"1.0","data":{"propertyList":{"ProdNbr":"P3245-LVE","Version":"10.12.114"}}}')
        return resp(401)
    monkeypatch.setattr(cli.http, "request", req)
    r = cli.web_probe("10.0.0.9", 80, args())
    assert r["vendor"] == "Axis" and r["model"] == "P3245-LVE" and r["firmware"] == "10.12.114" and r["onvif"] == ""
    assert [x.check for x in cli.findings([r])] == ["camera-exposed"]


def test_web_probe_not_a_camera(monkeypatch):
    monkeypatch.setattr(cli.http, "request", lambda *a, **k: resp(body="<title>Intranet</title>"))
    assert cli.web_probe("10.0.0.9", 80, args()) is None


def test_hikvision_build():
    assert cli.hik_build("V5.5.0 build 170725") == 170725 and cli.hik_build("V5.7.3") is None
    row = {"host": "h", "port": 80, "service": "web", "vendor": "Hikvision", "model": "HIKVISION DS-2CD2143G0-I", "firmware": "V5.7.3 build 220112",
           "onvif": "", "users": [], "snapshots": [], "server": "App-webs/"}
    assert [x.check for x in cli.findings([row])] == ["camera-exposed"]
    row["firmware"] = "V5.5.82 build 190220"
    assert "camera-hikvision-cve-2021-36260" in [x.check for x in cli.findings([row])]


def test_rtsp_and_dvrip_findings():
    rows = [{"host": "h", "port": 554, "service": "rtsp", "vendor": "", "server": "x", "open": ["/live"], "auth": {"Basic": ["/a"]}},
            {"host": "h", "port": 34567, "service": "dvrip", "vendor": "XiongMai NetSurveillance", "server": "DVRIP"}]
    f = {x.check: x for x in cli.findings(rows)}
    assert set(f) == {"camera-rtsp-noauth", "camera-rtsp-basic", "camera-xiongmai-dvrip"}
    assert f["camera-rtsp-noauth"].evidence["urls"] == ["rtsp://h:554/live"]


# --- final pass: ONVIF media profiles / stream URIs, WS-Discovery ------------------------------------------------------------
PROFILES = ('<env:Envelope><env:Body><trt:GetProfilesResponse><trt:Profiles fixed="true" token="Profile_1"><tt:Name>mainStream</tt:Name>'
            '</trt:Profiles><trt:Profiles fixed="true" token="Profile_2"><tt:Name>subStream</tt:Name></trt:Profiles>'
            '</trt:GetProfilesResponse></env:Body></env:Envelope>')


def stream(tok):
    n = tok[-1]
    return ('<env:Envelope><env:Body><trt:GetStreamUriResponse><trt:MediaUri><tt:Uri>rtsp://10.0.0.9:554/cam/realmonitor?channel=1'
            '&amp;subtype=%d</tt:Uri></trt:MediaUri></trt:GetStreamUriResponse></env:Body></env:Envelope>' % (int(n) - 1))


def test_onvif_media_streams(monkeypatch):
    def req(host, port, path="/", method="GET", headers=None, body=b"", **kw):
        if path == "/":
            return resp(body="<title>WEB SERVICE</title><script src='/RPC2_Login'>")
        if path == "/onvif/device_service":
            return resp(body=INFO if b"GetDeviceInformation" in body else USERS)
        if path == "/onvif/Media" and b"GetProfiles" in body:
            return resp(body=PROFILES)
        if path == "/onvif/Media" and b"GetStreamUri" in body:
            tok = body.split(b"<ProfileToken>")[1].split(b"<")[0].decode()
            return resp(body=stream(tok))
        return resp(404)
    monkeypatch.setattr(cli.http, "request", req)
    r = cli.web_probe("10.0.0.9", 80, args(no_snapshot=True))
    assert r["profiles"] == ["mainStream", "subStream"]
    assert r["streams"] == ["rtsp://10.0.0.9:554/cam/realmonitor?channel=1&subtype=0", "rtsp://10.0.0.9:554/cam/realmonitor?channel=1&subtype=1"]
    f = {x.check: x for x in cli.findings([r])}
    assert f["camera-onvif-noauth"].evidence["streams"] == r["streams"]


def test_ws_discovery(monkeypatch):
    import socket as _s
    import threading as _t
    srv = _s.socket(_s.AF_INET, _s.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]

    def answer():
        data, addr = srv.recvfrom(65535)
        assert b"NetworkVideoTransmitter" in data
        srv.sendto(b'<e:Envelope><e:Body><d:ProbeMatches><d:ProbeMatch><d:Scopes>onvif://www.onvif.org/name/IPC '
                   b'onvif://www.onvif.org/hardware/DS-2CD2043</d:Scopes><d:XAddrs>http://127.0.0.1:8899/onvif/device_service</d:XAddrs>'
                   b'</d:ProbeMatch></d:ProbeMatches></e:Body></e:Envelope>', addr)
    _t.Thread(target=answer, daemon=True).start()
    try:
        got = cli.ws_discover(wait=1.5, group="127.0.0.1", port=port)
    finally:
        srv.close()
    assert got == [{"host": "127.0.0.1", "xaddrs": ["http://127.0.0.1:8899/onvif/device_service"],
                    "scopes": ["onvif://www.onvif.org/name/IPC", "onvif://www.onvif.org/hardware/DS-2CD2043"]}]
