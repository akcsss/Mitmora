"""Record how mitmproxy's flow filters behave, for Mitmora's compatibility tests.

Builds a set of flows with mitmproxy's own classes, then records for every expression whether
mitmproxy accepts it and which flows it matches. The flows are described in the output too,
so the Rust tests (`crates/mitmora-filter/tests/mitmproxy_compat.rs`) build the same ones.

Usage (in a virtual environment):
    pip install "mitmproxy==12.2.3"
    python tests/fixtures/mitmproxy/generate_filters.py
"""

import gzip
import json
from pathlib import Path

from mitmproxy import flowfilter, http, tcp, version, websocket
from mitmproxy.flow import Error
from mitmproxy.test import tflow

HERE = Path(__file__).parent

# Flow descriptions: bodies are hex so any bytes survive JSON.
FLOWS = [
    {
        "name": "html",
        "client": ["127.0.0.1", 50000],
        "server": ["mitmora.com", 80],
        "request": {
            "method": "GET", "scheme": "http", "host": "mitmora.com", "port": 80,
            "path": "/index.html?q=1", "http_version": "HTTP/1.1",
            "headers": [["Host", "mitmora.com"], ["User-Agent", "curl/8.0"]],
            "content": "",
        },
        "response": {
            "status": 200, "reason": "OK", "http_version": "HTTP/1.1",
            "headers": [["Content-Type", "text/html; charset=utf-8"], ["Server", "nginx"]],
            "content": b"<html>hello world</html>".hex(),
        },
    },
    {
        "name": "json_gzip",
        "client": ["192.168.1.20", 61000],
        "server": ["api.test", 8443],
        "marked": ":star:",
        "comment": "check the user id\nsecond line",
        "request": {
            "method": "POST", "scheme": "https", "host": "api.test", "port": 8443,
            "path": "/v1/users", "http_version": "HTTP/1.1",
            "headers": [["Host", "api.test:8443"], ["Content-Type", "application/json"]],
            "content": '{"name": "张三"}'.encode().hex(),
        },
        "response": {
            "status": 201, "reason": "Created", "http_version": "HTTP/1.1",
            "headers": [["content-type", "application/json"], ["Content-Encoding", "gzip"]],
            "content": gzip.compress(b'{"id": 7, "token": "SECRET"}', mtime=0).hex(),
        },
    },
    {
        "name": "pending_upload",
        "client": ["10.0.0.5", 52000],
        "server": ["upload.test", 80],
        "request": {
            "method": "PUT", "scheme": "http", "host": "upload.test", "port": 80,
            "path": "/files/a.bin", "http_version": "HTTP/1.1",
            "headers": [["Host", "upload.test"], ["Content-Type", "application/octet-stream"]],
            "content": bytes([0, 1, 2, 255, 0x61, 0x62]).hex(),
        },
    },
    {
        "name": "failed",
        "client": ["127.0.0.1", 50001],
        "server": ["down.test", 443],
        "error": "Connection refused",
        "request": {
            "method": "GET", "scheme": "https", "host": "down.test", "port": 443,
            "path": "/", "http_version": "HTTP/2.0",
            "headers": [],
            "authority": "down.test",
            "content": "",
        },
    },
    {
        "name": "script_asset",
        "client": ["::1", 60000],
        "server": ["cdn.test", 80],
        "request": {
            "method": "GET", "scheme": "http", "host": "10.1.1.1", "port": 80,
            "path": "/static/app.js", "http_version": "HTTP/1.1",
            "headers": [["Host", "cdn.test"], ["Accept", "*/*"]],
            "content": "",
        },
        "response": {
            "status": 304, "reason": "Not Modified", "http_version": "HTTP/1.1",
            "headers": [["Content-Type", "application/javascript"]],
            "content": "",
        },
    },
    {
        "name": "image_missing",
        "client": ["127.0.0.1", 50002],
        "server": ["img.test", 80],
        "request": {
            "method": "GET", "scheme": "http", "host": "img.test", "port": 80,
            "path": "/logo.png", "http_version": "HTTP/1.1",
            "headers": [["Host", "img.test:80"]],
            "content": "",
        },
        "response": {
            "status": 404, "reason": "Not Found", "http_version": "HTTP/1.1",
            "headers": [["Content-Type", "image/png"]],
            "content": b"not found".hex(),
        },
    },
    {
        "name": "websocket",
        "client": ["127.0.0.1", 50003],
        "server": ["ws.test", 80],
        "request": {
            "method": "GET", "scheme": "http", "host": "ws.test", "port": 80,
            "path": "/chat", "http_version": "HTTP/1.1",
            "headers": [["Host", "ws.test"], ["Upgrade", "websocket"], ["Connection", "Upgrade"]],
            "content": "",
        },
        "response": {
            "status": 101, "reason": "Switching Protocols", "http_version": "HTTP/1.1",
            "headers": [["Upgrade", "websocket"], ["Connection", "Upgrade"]],
            "content": "",
        },
        "websocket": [[True, b"hello server".hex()], [False, b"hello client".hex()]],
    },
    {
        "name": "tcp",
        "kind": "tcp",
        "client": ["10.0.0.9", 40000],
        "server": ["mail.test", 25],
        "messages": [[False, b"220 mail.test ready\r\n".hex()], [True, b"EHLO me\r\n".hex()]],
    },
    {
        "name": "tcp_failed",
        "kind": "tcp",
        "client": ["10.0.0.9", 40001],
        "server": ["mail.test", 25],
        "error": "connection reset",
        "messages": [],
    },
]

EXPRESSIONS = [
    # Single filters without a value.
    "~all", "~q", "~s", "~e", "~a", "~http", "~websocket", "~tcp", "~udp", "~dns",
    "~marked", "~replay", "~replayq", "~replays",
    # Status codes.
    "~c 200", "~c 404", "~c 0201", "~c 99999999999999999999", "~c 200x",
    # URLs, domains, methods.
    "mitmora", "~u mitmora.com", "~u ^https://", "~u \\.js$", "~u /v1/users$", "~u 'q=1'",
    "~d mitmora.com", "~d ^cdn\\.test$", "~d 10\\.1\\.1\\.1", "~d API.TEST", "~d down",
    "~m GET", "~m ^p", "~m put", "~m '^(GET|POST)$'",
    # Headers and content types.
    "~h 'host: mitmora.com'", "~h ^server", "~hq user-agent", "~hs nginx", "~hq nginx",
    "~h 'content-type: image'", "~t json", "~tq json", "~ts json", "~t html", "~ts octet",
    "~tq octet", "~t '^image/png$'",
    # Bodies and messages.
    "~b hello", "~bq hello", "~bs hello", "~b token", "~b SECRET", "~bs secret",
    "~b 张三", "~bq '\\x00\\x01'", "~b EHLO", "~bq EHLO", "~bs EHLO", "~bs ready",
    "~b 'world</html>$'", "~b ''", "~bq ''",
    # Addresses.
    "~src 127.0.0.1", "~src ^::1:", "~src :50000$", "~dst mitmora.com:80",
    "~dst mail", "~dst ':25$'",
    # Marker, comment, metadata.
    "~marker star", "~marker ^$", "~comment user", "~comment '^second'", "~meta .*",
    "~meta x",
    # Operators.
    "!~s", "!!~q", "! ~e", "~q & ~e", "~q | ~tcp", "~s & !~c 200", "~d test & ~m GET | ~tcp",
    "~d test & (~m GET | ~tcp)", "~q | ~s ~e", "~h host ~c 200", "!(~s)", "(~d a & ~m p)",
    "~m GET ~d mitmora", "foo bar", "~d a&~q", "a|b", "&x", "~q & &x", "a!b",
    "(~d mitmora | ~d cdn) & ~s", "~tcp & ~b ready", "~http & !~websocket",
    # Quoting.
    "~u \"mitmora\\.com\"", "~u 'index\\.html'", "~d \"API\\.TEST\"", "~b \"hello\\tworld\"",
    "~b 'hello world'", "~h \"agent: curl\"", "~u '\\\\.js'",
    # Rejected by mitmproxy.
    "", " ", "~", "~xx", "~h", "~c", "~c abc", "~dfoo", "~c200", "~d (a)", "~u a)", "(~q",
    "~q)", "~q &", "| ~q", "~u '(unclosed'", "~u 'unterminated", "()", "~q~s", "(~q)",
    "~q&~s", "~q|~s", "(~s | ~e)", "~q (~s | ~e) & ~c 200", "(~q ~s)", "!~q)",
]


def build(spec: dict):
    if spec.get("kind") == "tcp":
        flow = tflow.ttcpflow()
        flow.messages = [
            tcp.TCPMessage(from_client, bytes.fromhex(content))
            for from_client, content in spec["messages"]
        ]
    else:
        flow = tflow.tflow()
        flow.request = request(spec["request"])
        flow.response = response(spec["response"]) if "response" in spec else None
        if "websocket" in spec:
            flow.websocket = websocket.WebSocketData(messages=[
                websocket.WebSocketMessage(1, from_client, bytes.fromhex(content))
                for from_client, content in spec["websocket"]
            ])
    flow.client_conn.peername = tuple(spec["client"])
    flow.server_conn.address = tuple(spec["server"])
    flow.marked = spec.get("marked", "")
    flow.comment = spec.get("comment", "")
    flow.error = Error(spec["error"]) if spec.get("error") else None
    return flow


def request(spec: dict) -> http.Request:
    return http.Request(
        host=spec["host"], port=spec["port"], method=spec["method"].encode(),
        scheme=spec["scheme"].encode(), authority=spec.get("authority", "").encode(),
        path=spec["path"].encode(), http_version=spec["http_version"].encode(),
        headers=headers(spec["headers"]), content=bytes.fromhex(spec["content"]),
        trailers=None, timestamp_start=0, timestamp_end=0,
    )


def response(spec: dict) -> http.Response:
    message = http.Response(
        http_version=spec["http_version"].encode(), status_code=spec["status"],
        reason=spec["reason"].encode(), headers=headers(spec["headers"]), content=None,
        trailers=None, timestamp_start=0, timestamp_end=0,
    )
    message.raw_content = bytes.fromhex(spec["content"])
    return message


def headers(fields: list) -> http.Headers:
    return http.Headers([(name.encode(), value.encode()) for name, value in fields])


def main() -> None:
    flows = [build(spec) for spec in FLOWS]
    cases = []
    for expression in EXPRESSIONS:
        try:
            parsed = flowfilter.parse(expression)
        except ValueError:
            cases.append({"expression": expression, "valid": False})
            continue
        matches = [spec["name"] for spec, flow in zip(FLOWS, flows) if parsed(flow)]
        cases.append({"expression": expression, "valid": True, "matches": matches})
    output = {
        "mitmproxy": version.VERSION,
        "flows": FLOWS,
        "cases": cases,
    }
    text = json.dumps(output, ensure_ascii=False, indent=1) + "\n"
    (HERE / "filters.json").write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
