"""Generate or verify native flow fixtures using mitmproxy itself.

    uv run --no-project --with mitmproxy==12.2.3 python tests/fixtures/mitmproxy/generate_mitm.py
    uv run --no-project --with mitmproxy==12.2.3 python tests/fixtures/mitmproxy/generate_mitm.py --verify PATH
"""

import argparse
import gzip
from pathlib import Path
from uuid import UUID

from mitmproxy import certs, connection, dns, http, io, tcp, udp, websocket
from mitmproxy.flow import Error
from wsproto.frame_protocol import Opcode


HERE = Path(__file__).parent
FIXTURE = HERE / "mitmproxy_export.mitm"
TIME = 1765000000.25


def connections(transport="tcp"):
    client = connection.Client(
        peername=("::1", 50000, 0, 4),
        sockname=("127.0.0.1", 8080),
        timestamp_start=TIME,
        transport_protocol=transport,
    )
    server = connection.Server(
        address=("mitmora.test", 443),
        peername=("192.0.2.1", 443),
        timestamp_start=TIME,
        transport_protocol=transport,
    )
    return client, server


def http_flow(path):
    flow = http.HTTPFlow(*connections())
    flow.request = http.Request.make(
        "POST",
        f"https://mitmora.test{path}",
        b"\x00\xff\x01",
        [(b"X-Test", b"\xff"), (b"x-Test", b"two")],
    )
    flow.request.timestamp_start = TIME
    flow.request.timestamp_end = TIME + 0.25
    flow.request.trailers = http.Headers([(b"X-Sum", b"trailer")])
    return flow


def flows():
    flow = http_flow("/compressed?q=%FF")
    tls = flow.server_conn
    tls.tls = True
    tls.sni = "mitmora.test"
    tls.tls_version = "TLSv1.3"
    tls.alpn = b"h2"
    tls.alpn_offers = [b"h2", b"http/1.1"]
    tls.cipher = "TLS_AES_128_GCM_SHA256"
    tls.cipher_list = [tls.cipher]
    tls.timestamp_tls_setup = TIME
    tls.certificate_list = [certs.Cert.from_pem((HERE / "mitmproxy-ca-cert.pem").read_bytes())]
    flow.response = http.Response.make(200, b"", {"Content-Encoding": "gzip"})
    flow.response.raw_content = gzip.compress(b"payload", mtime=0)
    flow.response.headers["content-length"] = str(len(flow.response.raw_content))
    flow.response.timestamp_start = TIME + 0.5
    flow.response.timestamp_end = TIME + 0.75
    flow.marked = ":star:"
    flow.comment = "二进制请求"
    flow.is_replay = "request"
    yield flow

    failed = http_flow("/failed")
    failed.error = Error("upstream closed", TIME + 1)
    yield failed

    upgraded = http_flow("/socket")
    upgraded.response = http.Response.make(101)
    upgraded.response.timestamp_start = TIME
    upgraded.response.timestamp_end = TIME
    upgraded.websocket = websocket.WebSocketData(
        messages=[
            websocket.WebSocketMessage(Opcode.TEXT, True, b"ping", TIME),
            websocket.WebSocketMessage(Opcode.BINARY, False, b"\x00\xff", TIME + 1, dropped=True),
        ],
        closed_by_client=True,
        close_code=1000,
        close_reason="done",
        timestamp_end=TIME + 2,
    )
    yield upgraded

    stream = tcp.TCPFlow(*connections())
    stream.messages = [tcp.TCPMessage(True, b"\x00TCP", TIME)]
    yield stream

    datagrams = udp.UDPFlow(*connections("udp"))
    datagrams.messages = [
        udp.UDPMessage(True, b"\xffUDP", TIME),
        udp.UDPMessage(False, b"response", TIME + 1),
    ]
    yield datagrams

    query = dns.DNSFlow(*connections("udp"))
    query.request = dns.DNSMessage.unpack(
        bytes.fromhex("012301000001000000000000076578616d706c6504746573740000010001")
    )
    query.request.timestamp = TIME
    query.response = dns.DNSMessage.unpack(
        bytes.fromhex(
            "012381800001000100000000076578616d706c6504746573740000010001"
            "c00c000100010000003c0004c0000201"
        )
    )
    query.response.timestamp = TIME + 1
    yield query


def generate():
    with FIXTURE.open("wb") as file:
        writer = io.FlowWriter(file)
        for index, flow in enumerate(flows(), start=1):
            flow.id = str(UUID(int=index))
            flow.client_conn.id = str(UUID(int=index + 100))
            flow.server_conn.id = str(UUID(int=index + 200))
            flow.timestamp_created = TIME
            writer.add(flow)


def verify(path):
    with FIXTURE.open("rb") as file:
        expected = [flow.get_state() for flow in io.FlowReader(file).stream()]
    with path.open("rb") as file:
        actual = [flow.get_state() for flow in io.FlowReader(file).stream()]
    assert len(actual) == len(expected), f"expected {len(expected)} flows, read {len(actual)}"
    for want, found in zip(expected, actual, strict=True):
        assert found == want, f"state differs for {want['type']} flow {want['id']}"
    print(f"mitmproxy read all {len(actual)} Mitmora records and verified their state")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify", type=Path)
    args = parser.parse_args()
    if args.verify:
        verify(args.verify)
    else:
        generate()
