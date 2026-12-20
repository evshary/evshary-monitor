"""Expose a restricted Docker inspection/log API over a dedicated Unix socket."""
import datetime as dt
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import re
import socket
import tempfile
import threading
import time
from socketserver import ThreadingUnixStreamServer
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SOCKET = Path(__file__).resolve().parents[1] / "runtime/docker-reader/docker.sock"
VECTOR_SOCKET = SOCKET.with_name("vector.sock")
CURSORS = SOCKET.with_name("cursors.json")
REPLAY_DIR = SOCKET.parent / "replay"
DOCKER_SOCKET = "/var/run/docker.sock"
ALLOWED = re.compile(
    r"^(/v[0-9.]+)?/(_ping|version|info|events|containers/json|containers/[a-f0-9]+/(logs|json))$"
)
MAX_METADATA = 8 * 1024 * 1024


class DockerConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(DOCKER_SOCKET)


def safe_labels(labels):
    return {key: value for key, value in (labels or {}).items()
            if key.startswith(("com.docker.compose.", "crowdsec."))}


def inspect_metadata(data):
    config = data.get("Config") or {}
    return {
        "Id": data.get("Id"), "Name": data.get("Name"), "Created": data.get("Created"),
        "Image": data.get("Image"),
        "State": {key: (data.get("State") or {}).get(key) for key in ("Status", "Running", "StartedAt")},
        "Config": {"Image": config.get("Image"), "Labels": safe_labels(config.get("Labels")), "Tty": config.get("Tty", False)},
    }


TIMESTAMP = re.compile(rb"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z ")
MAX_FRAME = 8 * 1024 * 1024


def timestamp_ns(message):
    match = TIMESTAMP.match(message)
    if not match:
        return None
    seconds = int(dt.datetime.fromisoformat(match[1].decode()).replace(tzinfo=dt.timezone.utc).timestamp())
    fraction = int((match[2] or b"").ljust(9, b"0"))
    return seconds * 10**9 + fraction


class ReplayState:
    def __init__(self):
        self.lock = threading.Lock()
        self.last_saved = 0
        self.last_cleanup = 0
        REPLAY_DIR.mkdir(exist_ok=True, mode=0o755)
        for path in REPLAY_DIR.glob("*.jsonl"):
            if time.time() - path.stat().st_mtime > 3 * 86400:
                path.unlink(missing_ok=True)
        try:
            saved = json.loads(CURSORS.read_text())
        except (OSError, ValueError):
            saved = {}
        if not isinstance(saved, dict):
            saved = {}
        if saved.get("version") == 2:
            self.cursors = saved["containers"]
        else:
            self.cursors = saved
            # Existing containers are already monitored. Seed only during the
            # initial migration so an upgrade cannot re-read all historic logs.
            connection = DockerConnection("localhost", timeout=10)
            try:
                connection.request("GET", "/containers/json?all=true")
                response = connection.getresponse()
                if response.status == 200:
                    for item in json.loads(response.read(MAX_METADATA)):
                        self.cursors.setdefault(item["Id"], {"time": time.time_ns(), "hashes": []})
            finally:
                connection.close()
        self._save()

    def snapshot(self, container, since):
        with self.lock:
            # New containers can have started while Vector was unavailable.
            # Read at most one day of retained logs when first discovered.
            if container not in self.cursors:
                self.cursors[container] = {"time": max(0, since - 86400) * 10**9, "hashes": []}
                self._save()
            saved = self.cursors[container]
            return saved["time"], set(saved["hashes"])

    def advance(self, container, timestamp, digest):
        with self.lock:
            old = self.cursors.setdefault(container, {"time": timestamp, "hashes": []})
            if timestamp > old["time"]:
                self.cursors[container] = {"time": timestamp, "hashes": [digest]}
            elif timestamp == old["time"] and digest not in old["hashes"]:
                old["hashes"].append(digest)
            if time.monotonic() - self.last_saved >= 15:
                self._save()

    def _save(self):
        if time.monotonic() - self.last_cleanup > 3600:
            cutoff = time.time_ns() - 30 * 86400 * 10**9
            self.cursors = {key: value for key, value in self.cursors.items() if value["time"] >= cutoff}
            for log in REPLAY_DIR.glob("*.jsonl"):
                if time.time() - log.stat().st_mtime > 3 * 86400:
                    log.unlink(missing_ok=True)
            self.last_cleanup = time.monotonic()
        with tempfile.NamedTemporaryFile(mode="w", dir=CURSORS.parent, delete=False) as temp:
            path = Path(temp.name)
            json.dump({"version": 2, "containers": self.cursors}, temp)
            temp.flush()
            os.fsync(temp.fileno())
        try:
            path.replace(CURSORS)
        finally:
            path.unlink(missing_ok=True)
        self.last_saved = time.monotonic()

    def save(self):
        with self.lock:
            self._save()


def docker_frames(response):
    """Preserve Docker multiplex headers, or raw TTY lines."""
    buffer = bytearray()
    multiplex = None
    while chunk := response.read1(65536):
        buffer.extend(chunk)
        if multiplex is None and len(buffer) >= 8:
            multiplex = buffer[0] in (0, 1, 2, 3) and buffer[1:4] == b"\x00\x00\x00"
        while buffer:
            if multiplex is None:
                break
            if multiplex:
                if len(buffer) < 8:
                    break
                length = int.from_bytes(buffer[4:8], "big")
                if length > MAX_FRAME:
                    raise ValueError("Docker log frame exceeds size limit")
                if len(buffer) < 8 + length:
                    break
                frame = bytes(buffer[:8 + length])
                del buffer[:8 + length]
                yield frame, frame[8:]
            else:
                newline = buffer.find(b"\n")
                if newline < 0:
                    if len(buffer) > MAX_FRAME:
                        yield bytes(buffer), b""
                        buffer.clear()
                    break
                line = bytes(buffer[:newline + 1])
                del buffer[:newline + 1]
                yield line, line
    if buffer:
        yield bytes(buffer), bytes(buffer)


def replay_request(url, replay):
    parts = urlsplit(url)
    match = re.fullmatch(r"(?:/v[0-9.]+)?/containers/([a-f0-9]+)/logs", parts.path)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    if not replay or not match or query.get("follow") not in {"true", "1"} or query.get("timestamps") not in {"true", "1"}:
        return url, None
    try:
        since = int(query.get("since", str(int(time.time()))))
    except ValueError:
        since = int(time.time())
    container = match[1]
    cursor, hashes = replay.snapshot(container, since)
    query["since"] = str(max(int(time.time()) - 86400, min(since, cursor // 10**9)))
    # Vector deliberately ignores records from before its initial timestamp.
    # Route replayed records through its durable file input instead.
    boundary = (since + 2) * 10**9
    return urlunsplit(("", "", parts.path, urlencode(query), "")), (container, cursor, hashes, boundary)


def container_metadata(container):
    conn = DockerConnection("localhost", timeout=10)
    try:
        conn.request("GET", f"/containers/{container}/json")
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("Container metadata unavailable")
        return inspect_metadata(json.loads(response.read(MAX_METADATA)))
    finally:
        conn.close()


def spool_replay(container, metadata, frame, message, timestamp):
    match = TIMESTAMP.match(message)
    if not match:
        return
    stream = "stderr" if frame and frame[0] == 2 else "stdout"
    event = {
        "container_name": (metadata.get("Name") or container).lstrip("/"),
        "container_id": container,
        "image": (metadata.get("Config") or {}).get("Image"),
        "message": message[match.end():].decode(errors="replace").rstrip("\r\n"),
        "timestamp": match[0].decode().strip(),
        "stream": stream,
        "replayed": True,
    }
    path = REPLAY_DIR / f"{dt.datetime.now(dt.timezone.utc):%Y%m%d}-{container}.jsonl"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(event, ensure_ascii=False) + "\n")
        handle.flush()
        os.fsync(handle.fileno())



class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def do_GET(self):
        self.forward()

    def do_HEAD(self):
        self.forward()

    def do_POST(self):
        self.send_error(403)

    do_PUT = do_DELETE = do_PATCH = do_POST

    def forward(self):
        path = urlsplit(self.path).path
        if not ALLOWED.fullmatch(path):
            self.send_error(403)
            return
        connection = DockerConnection("localhost", timeout=None)
        replay = getattr(self.server, "replay", None)
        url, checkpoint = replay_request(self.path, replay)
        try:
            connection.request(self.command, url)
            response = connection.getresponse()
            metadata = path.endswith("/json") and "/containers/" in path and not path.endswith("/containers/json")
            info = path.endswith("/info")
            container_list = path.endswith("/containers/json")
            if response.status == 200 and self.command == "GET" and (metadata or info or container_list):
                raw = response.read(MAX_METADATA + 1)
                if len(raw) > MAX_METADATA:
                    self.send_error(502)
                    return
                data = json.loads(raw)
                if metadata:
                    data = inspect_metadata(data)
                elif container_list:
                    data = [{**{key: item.get(key) for key in ("Id", "Names", "Image", "ImageID", "Created", "State", "Status", "Ports")},
                             "Labels": safe_labels(item.get("Labels"))} for item in data]
                else:
                    data = {key: data[key] for key in ("Swarm", "ServerVersion", "OSType", "Architecture")
                            if key in data}
                body = json.dumps(data).encode()
                self.send_response(response.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(response.status)
            for name in ("Content-Type", "API-Version", "Docker-Experimental", "OSType"):
                if value := response.getheader(name):
                    self.send_header(name, value)
            if self.command == "HEAD":
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            if checkpoint and response.status == 200:
                container, cursor, hashes, boundary = checkpoint
                metadata = None
                for frame, message in docker_frames(response):
                    timestamp = timestamp_ns(message)
                    digest = hashlib.sha256(message).hexdigest()
                    if timestamp is not None and (timestamp < cursor or (timestamp == cursor and digest in hashes)):
                        continue
                    if timestamp is not None and timestamp < boundary:
                        if metadata is None:
                            metadata = container_metadata(container)
                        spool_replay(container, metadata, frame, message, timestamp)
                    else:
                        self.chunk(frame)
                    if timestamp is not None:
                        replay.advance(container, timestamp, digest)
            else:
                while data := response.read1(65536):
                    self.chunk(data)
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except (OSError, ValueError, http.client.HTTPException):
            self.close_connection = True
        finally:
            connection.close()
            if checkpoint:
                replay.save()

    def chunk(self, data):
        self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        self.wfile.flush()


class Server(ThreadingUnixStreamServer):
    daemon_threads = True
    request_queue_size = 128


if __name__ == "__main__":
    SOCKET.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    for path in (SOCKET, VECTOR_SOCKET):
        if path.exists():
            if not path.is_socket():
                raise RuntimeError("Docker reader path is not a socket")
            path.unlink()
    with Server(str(SOCKET), Handler) as server, Server(str(VECTOR_SOCKET), Handler) as vector:
        SOCKET.chmod(0o666)
        VECTOR_SOCKET.chmod(0o666)
        vector.replay = ReplayState()
        thread = threading.Thread(target=vector.serve_forever, daemon=True)
        thread.start()
        server.serve_forever()
