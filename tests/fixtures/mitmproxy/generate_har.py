"""Record how mitmproxy writes and reads HAR files, for Mitmora's compatibility tests.

1. Builds flows with mitmproxy's own classes and exports them with mitmproxy's `SaveHar`
   (`mitmproxy_export.har`). `crates/mitmora-formats/tests/mitmproxy_har.rs` imports that file
   and compares with the flow descriptions in `har_expected.json`.
2. Reads `mitmora_export.har` (written by Mitmora, checked by the same Rust test) with
   mitmproxy's `io.har` and records what mitmproxy sees in `mitmora_export_read.json`.

Usage (in a virtual environment):
    pip install "mitmproxy==12.2.3"
    python tests/fixtures/mitmproxy/generate_har.py
"""

import json
from pathlib import Path

from mitmproxy import connection, http, version
from mitmproxy.addons.savehar import SaveHar
from mitmproxy.flow import Error
from mitmproxy.io import har as har_io

HERE = Path(__file__).parent
T0 = 1_765_000_000.0


def write(name, text):
    """Writes UTF-8 with LF line endings on every OS (the Windows default is neither)."""
    with open(HERE / name, "w", encoding="utf-8", newline="\n") as file:
        file.write(text)


def make_flow(method, url, req_headers, req_body, status, resp_headers, resp_body):
    client = connection.Client(
        peername=("127.0.0.1", 50000), sockname=("127.0.0.1", 8080), timestamp_start=T0
    )
    server = connection.Server(address=("mitmora.com", 443))
    server.peername = ("93.184.216.34", 443)
    flow = http.HTTPFlow(client, server)
    flow.request = http.Request.make(method, url, req_body, req_headers)
    flow.request.timestamp_start = T0
    flow.request.timestamp_end = T0 + 0.01
    if status is not None:
        flow.response = http.Response.make(status, resp_body, resp_headers)
        flow.response.timestamp_start = T0 + 0.1
        flow.response.timestamp_end = T0 + 0.15
    return flow


def flows():
    json_body = b'{"items":[1,2,3],"name":"\xe4\xb8\xad"}'
    yield "gzip_json", make_flow(
        "GET",
        "https://mitmora.com/api/items?q=%E4%B8%AD&page=2",
        {"Host": "mitmora.com", "Cookie": "sid=abc; theme=dark"},
        b"",
        200,
        {
            "Content-Type": "application/json",
            "Content-Encoding": "gzip",
            "Set-Cookie": "sid=new; Path=/; HttpOnly",
        },
        # `Response.make` sets `content`, which mitmproxy gzips for the Content-Encoding header.
        json_body,
    ), json_body
    form = b"name=a+b&n=1"
    yield "form_post", make_flow(
        "POST",
        "https://mitmora.com/submit",
        {"Host": "mitmora.com", "Content-Type": "application/x-www-form-urlencoded"},
        form,
        302,
        {"Location": "/done"},
        b"",
    ), b""
    png = bytes.fromhex("89504e470d0a1a0a0000000d49484452")
    yield "binary_image", make_flow(
        "GET",
        "https://mitmora.com/logo.png",
        {"Host": "mitmora.com"},
        b"",
        200,
        {"Content-Type": "image/png"},
        png,
    ), png
    failed = make_flow(
        "GET", "https://mitmora.com/down", {"Host": "mitmora.com"}, b"", None, {}, b""
    )
    failed.error = Error("Server connection failed")
    yield "failed", failed, None


def describe(flow, decoded_body):
    request = flow.request
    return {
        "method": request.method,
        "url": request.pretty_url,
        "request_body": (request.raw_content or b"").hex(),
        "status": flow.response.status_code if flow.response else None,
        "response_body": None if decoded_body is None else decoded_body.hex(),
        "error": flow.error.msg if flow.error else None,
    }


def main():
    recorded = list(flows())
    har = SaveHar().make_har([flow for _, flow, _ in recorded])
    write("mitmproxy_export.har", json.dumps(har, indent=2, ensure_ascii=False))
    expected = {name: describe(flow, body) for name, flow, body in recorded}
    write("har_expected.json", json.dumps(expected, indent=2, ensure_ascii=False))

    ours = json.loads((HERE / "mitmora_export.har").read_text(encoding="utf-8"))
    read = []
    for entry in ours["log"]["entries"]:
        flow = har_io.request_to_flow(entry)
        read.append({
            "method": flow.request.method,
            "url": flow.request.pretty_url,
            "request_body": flow.request.content.hex(),
            "status": flow.response.status_code,
            "response_body": flow.response.content.hex(),
        })
    write("mitmora_export_read.json", json.dumps(read, indent=2))
    write("VERSION", f"mitmproxy {version.VERSION}\n")


if __name__ == "__main__":
    main()
