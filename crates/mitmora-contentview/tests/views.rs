#![allow(
    clippy::unwrap_used,
    reason = "integration tests and their helpers fail by panicking"
)]

use std::time::{Duration, Instant};

use mitmora_contentview::{MAX_RENDER_LINES, Metadata, Registry, TokenKind};

#[test]
fn auto_renders_json_and_highlights_tokens() {
    let reg = Registry::builtin();
    let data = br#"{"name":"mitmora","ok":true,"count":42,"empty":null,"tags":["a","b"]}"#;
    let (id, view) = reg.render_auto(data, &Metadata::with_content_type("application/json"));
    assert_eq!(id, "json");
    assert_eq!(view.description, "JSON");
    insta::assert_snapshot!(view.to_plain_text(), @r#"
    {
      "name": "mitmora",
      "ok": true,
      "count": 42,
      "empty": null,
      "tags": [
        "a",
        "b"
      ]
    }
    "#);
    assert!(
        view.lines
            .iter()
            .any(|l| l.spans.iter().any(|s| s.kind == TokenKind::Key))
    );
    assert!(
        view.lines
            .iter()
            .any(|l| l.spans.iter().any(|s| s.kind == TokenKind::Bool))
    );
}

#[test]
fn auto_sniffs_json_without_content_type_and_falls_back_on_invalid() {
    let reg = Registry::builtin();
    let (id, _) = reg.render_auto(br#"{"a":1}"#, &Metadata::default());
    assert_eq!(id, "json");

    let (id, view) = reg.render_auto(
        b"{not json",
        &Metadata::with_content_type("application/json"),
    );
    assert_eq!(id, "raw");
    assert_eq!(view.to_plain_text(), "{not json");
}

#[test]
fn xml_and_html_beautify_and_highlight() {
    let reg = Registry::builtin();
    let html = b"<!DOCTYPE html><html><body><!-- note --><img src=\"a.png\"><p class='x'>Hello</p></body></html>";
    let (id, view) = reg.render_auto(
        html,
        &Metadata::with_content_type("text/html; charset=utf-8"),
    );
    assert_eq!(id, "xml_html");
    insta::assert_snapshot!(view.to_plain_text(), @r#"
    <!DOCTYPE html>
    <html>
      <body>
        <!-- note -->
        <img src="a.png">
        <p class='x'>
          Hello
        </p>
      </body>
    </html>
    "#);
}

#[test]
fn urlencoded_form_decodes_percent_and_plus() {
    let reg = Registry::builtin();
    let body = b"name=John+Doe&city=%E5%8C%97%E4%BA%AC&empty=";
    let (id, view) = reg.render_auto(
        body,
        &Metadata::with_content_type("application/x-www-form-urlencoded"),
    );
    assert_eq!(id, "urlencoded");
    insta::assert_snapshot!(view.to_plain_text(), @r#"
    name: John Doe
    city: 北京
    empty: 
    "#);
}

#[test]
fn multipart_form_splits_text_and_binary_parts() {
    let reg = Registry::builtin();
    let body = b"--abc\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nalice\r\n--abc\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n\x00\x01\x02\x03\r\n--abc--\r\n";
    let (id, view) = reg.render_auto(
        body,
        &Metadata::with_content_type("multipart/form-data; boundary=abc"),
    );
    assert_eq!(id, "multipart");
    insta::assert_snapshot!(view.to_plain_text(), @r#"
    Part 1 (name=user)
      Content-Disposition: form-data; name="user"
      alice

    Part 2 (name=file, filename=a.bin)
      Content-Disposition: form-data; name="file"; filename="a.bin"
      Content-Type: application/octet-stream
      <binary data: 4 bytes>
    "#);
}

#[test]
fn image_metadata_sniffs_png_and_gif_headers() {
    let reg = Registry::builtin();
    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&640u32.to_be_bytes());
    png.extend_from_slice(&480u32.to_be_bytes());
    png.extend_from_slice(&[8, 6, 0, 0, 0]);
    let (id, view) = reg.render_auto(&png, &Metadata::with_content_type("image/png"));
    assert_eq!(id, "image");
    insta::assert_snapshot!(view.to_plain_text(), @r#"
    Format: PNG
    Dimensions: 640 x 480 px
    Details: 8-bit, color type 6
    Size: 29 bytes
    "#);

    let gif = b"GIF89a\x10\x00\x20\x00";
    let (id, view) = reg.render_auto(gif, &Metadata::default());
    assert_eq!(id, "image");
    assert!(view.to_plain_text().contains("16 x 32 px"));
}

#[test]
fn javascript_and_css_beautify() {
    let reg = Registry::builtin();
    let (id, js) = reg.render_auto(
        b"function hi(x){const s=\"a;b\";return x+1;}",
        &Metadata::with_content_type("application/javascript"),
    );
    assert_eq!(id, "javascript");
    insta::assert_snapshot!(js.to_plain_text(), @r#"
    function hi(x){
      const s="a;b";
      return x+1;
    }
    "#);

    let (id, css) = reg.render_auto(
        b"body{color:red;margin:0;}",
        &Metadata::with_content_type("text/css"),
    );
    assert_eq!(id, "css");
    insta::assert_snapshot!(css.to_plain_text(), @r#"
    body{
      color:red;
      margin:0;
    }
    "#);
}

#[test]
fn protobuf_and_grpc_and_grpc_web_decode() {
    let reg = Registry::builtin();
    // field 1: varint 150 (0x08 0x96 0x01), field 2: string "hi" (0x12 0x02 "hi")
    let proto = [0x08, 0x96, 0x01, 0x12, 0x02, b'h', b'i'];
    let (id, view) = reg.render_auto(
        &proto,
        &Metadata::with_content_type("application/x-protobuf"),
    );
    assert_eq!(id, "protobuf");
    insta::assert_snapshot!(view.to_plain_text(), @r#"
    1: 150  # sint: 75
    2: "hi"
    "#);

    // gRPC uncompressed frame + gRPC-Web trailer frame
    let mut grpc = vec![0, 0, 0, 0, proto.len() as u8];
    grpc.extend_from_slice(&proto);
    let trailer = b"grpc-status: 0\r\n";
    grpc.push(0x80);
    grpc.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
    grpc.extend_from_slice(trailer);

    let (id, view) = reg.render_auto(
        &grpc,
        &Metadata::with_content_type("application/grpc-web+proto"),
    );
    assert_eq!(id, "grpc");
    insta::assert_snapshot!(view.to_plain_text(), @r#"
    Message 1 (7 bytes)
    1: 150  # sint: 75
    2: "hi"
    ---
    gRPC-Web Trailers (frame 2)
    grpc-status: 0
    "#);
}

#[test]
fn msgpack_decodes_map_array_and_primitives() {
    let reg = Registry::builtin();
    // {"a": [1, true, nil]}
    let data = [
        0x81, // fixmap(1)
        0xa1, b'a', // fixstr("a")
        0x93, // fixarray(3)
        0x01, // 1
        0xc3, // true
        0xc0, // nil
    ];
    let (id, view) = reg.render_auto(&data, &Metadata::with_content_type("application/msgpack"));
    assert_eq!(id, "msgpack");
    insta::assert_snapshot!(view.to_plain_text(), @r#"
    {
      "a": [
        1,
        true,
        null
      ]
    }
    "#);
}

#[test]
fn hex_dump_formats_binary_fallback() {
    let reg = Registry::builtin();
    let data = b"\x00\x01\x02Hello\xff";
    let (id, view) = reg.render_auto(
        data,
        &Metadata::with_content_type("application/octet-stream"),
    );
    assert_eq!(id, "hex");
    insta::assert_snapshot!(
        view.to_plain_text(),
        @"00000000  00 01 02 48 65 6c 6c 6f  ff                       |...Hello.|"
    );
}

#[test]
fn json_keeps_member_order_and_big_numbers_as_written() {
    let reg = Registry::builtin();
    let data =
        r#"{"z":1,"a":{"y":123456789012345678901234567890,"b":1.50e3},"m":"caf\u00e9"}"#.as_bytes();
    let (_, view) = reg.render_auto(data, &Metadata::with_content_type("application/json"));
    insta::assert_snapshot!(view.to_plain_text(), @r#"
    {
      "z": 1,
      "a": {
        "y": 123456789012345678901234567890,
        "b": 1.50e3
      },
      "m": "café"
    }
    "#);
}

#[test]
fn multipart_with_an_overlong_boundary_is_refused_and_long_bodies_parse_fast() {
    let reg = Registry::builtin();
    let long = "b".repeat(16 * 1024);
    let meta = format!("multipart/form-data; boundary={long}");
    let body = vec![b'b'; 1 << 20];
    let multipart = reg.get("multipart").unwrap();
    assert!(
        multipart
            .render(&body, &Metadata::with_content_type(&meta))
            .is_err()
    );

    // A 70-character boundary over 8 MiB of near-misses stays linear.
    let boundary = "x".repeat(70);
    let mut body = Vec::new();
    for _ in 0..(8 << 20) / 71 {
        body.extend_from_slice(b"--");
        body.extend_from_slice(&boundary.as_bytes()[..69]);
    }
    let started = std::time::Instant::now();
    let meta = format!("multipart/form-data; boundary={boundary}");
    let _ = multipart.render(&body, &Metadata::with_content_type(&meta));
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
}

#[test]
fn huge_bodies_render_a_bounded_prefix() {
    let reg = Registry::builtin();
    let mut data = b"[".to_vec();
    for _ in 0..(4 << 20) / 4 {
        data.extend_from_slice(b"1,\n ");
    }
    data.extend_from_slice(b"1]");
    let started = std::time::Instant::now();
    let (_, view) = reg.render_auto(&data, &Metadata::with_content_type("application/json"));
    assert!(view.description.contains("first"), "{}", view.description);
    assert!(view.lines.len() <= mitmora_contentview::MAX_RENDER_LINES + 2);
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
}

fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write as _;

    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn grpc_frame(compressed: bool, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![u8::from(compressed)];
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

#[test]
fn compressed_frames_share_one_budget() {
    let reg = Registry::builtin();
    let meta = Metadata {
        content_type: Some("application/grpc"),
        grpc_encoding: Some("gzip"),
    };
    // Few lines per frame, so that the size is what counts.
    let mut message = vec![0x0a];
    message.extend_from_slice(&[0x80, 0x80, 0x80, 0x03]); // length 6 MiB
    message.extend(vec![b'x'; 6 << 20]);
    let body = grpc_frame(true, &gzip(&message)).repeat(4);
    assert!(body.len() < 1 << 20);
    let started = Instant::now();
    let (id, view) = reg.render_auto(&body, &meta);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(id, "grpc");
    let messages = view.lines.iter().filter(|line| {
        let text = line.spans.first().map(|span| span.text.as_str());
        text.is_some_and(|text| text.starts_with("Message "))
    });
    assert_eq!(messages.count(), 2, "the third would exceed 16 MiB");
    let last = view.lines.last().unwrap().text();
    assert!(
        last.contains("message 3 and later ones are not shown"),
        "{last}"
    );
}

#[test]
fn views_stop_at_the_line_limit() {
    let reg = Registry::builtin();
    let fields = [8u8, 1].repeat(MAX_RENDER_LINES * 4);
    let json = format!("[{}1]", "[1],".repeat(MAX_RENDER_LINES));
    let mut msgpack = vec![0xdd];
    msgpack.extend_from_slice(&(MAX_RENDER_LINES as u32 * 2).to_be_bytes());
    msgpack.extend(vec![1; MAX_RENDER_LINES * 2]);
    let cases: [(&str, Vec<u8>, &str, Option<&str>); 9] = [
        ("json", json.into_bytes(), "application/json", None),
        ("msgpack", msgpack, "application/msgpack", None),
        ("protobuf", fields.clone(), "application/x-protobuf", None),
        (
            "grpc",
            grpc_frame(true, &gzip(&fields)).repeat(4),
            "application/grpc",
            Some("gzip"),
        ),
        (
            "raw",
            b"a\n".repeat(MAX_RENDER_LINES * 2),
            "text/plain",
            None,
        ),
        (
            "javascript",
            b"{".repeat(MAX_RENDER_LINES * 2),
            "text/javascript",
            None,
        ),
        ("css", b"a;".repeat(MAX_RENDER_LINES * 2), "text/css", None),
        (
            "xml_html",
            b"<a>".repeat(MAX_RENDER_LINES * 2),
            "text/html",
            None,
        ),
        (
            "urlencoded",
            b"a=b&".repeat(MAX_RENDER_LINES * 2),
            "application/x-www-form-urlencoded",
            None,
        ),
    ];
    for (id, data, content_type, grpc_encoding) in cases {
        let meta = Metadata {
            content_type: Some(content_type),
            grpc_encoding,
        };
        let (used, view) = reg.render_auto(&data, &meta);
        assert_eq!(used, id);
        assert_eq!(view.lines.len(), MAX_RENDER_LINES + 1, "{id}");
        assert!(view.source_rows.len() <= MAX_RENDER_LINES, "{id}");
        let last = view.lines.last().unwrap().text();
        assert_eq!(last, "… only the first 100000 lines are shown", "{id}");
    }
}

#[test]
fn unfinished_json_nodes_cannot_be_folded() {
    let reg = Registry::builtin();
    let json = format!("[[1],[{}1]]", "1,".repeat(MAX_RENDER_LINES * 2));
    let view = reg.render_by_id("json", json.as_bytes(), &Metadata::default());
    let rows = view.unwrap().source_rows;
    assert_eq!(rows[0].end, None);
    assert_eq!(rows[1].end, Some(3), "the first item is complete");
    assert_eq!(rows[4].end, None);
}

#[test]
fn nested_messages_are_told_from_text() {
    let reg = Registry::builtin();
    let render = |data: &[u8]| {
        reg.render_by_id("protobuf", data, &Metadata::default())
            .unwrap()
            .to_plain_text()
    };
    let field = |tag: u8, content: &[u8]| {
        let mut field = vec![tag, content.len() as u8];
        field.extend_from_slice(content);
        field
    };
    // A string as field 1 starts with a line feed; its length can be a printable character.
    for len in [5, 32, 40, 100] {
        let text = "a".repeat(len);
        let nested = field(0x12, &field(0x0a, text.as_bytes()));
        assert_eq!(
            render(&nested),
            format!("2: {{\n  1: \"{text}\"\n}}"),
            "{len}"
        );
    }
    let two = [field(0x0a, b"id"), field(0x12, &[b'v'; 50])].concat();
    let value = "v".repeat(50);
    assert_eq!(
        render(&field(0x1a, &two)),
        format!("3: {{\n  1: \"id\"\n  2: \"{value}\"\n}}")
    );
    // Text that starts with an empty line stays text.
    for text in ["\n", "\nHello, world", "\n\n  <html>\n</html>\n", "中文\n"] {
        let rendered = render(&field(0x12, text.as_bytes()));
        let quoted = serde_json::to_string(text).unwrap();
        assert_eq!(rendered, format!("2: {quoted}"));
    }
}

#[test]
fn long_bodies_are_cut_between_characters() {
    let reg = Registry::builtin();
    for padding in 0..3 {
        let mut html = "a".repeat(padding);
        html.push_str("<p>");
        while html.len() < mitmora_contentview::MAX_RENDER_BYTES + 100 {
            html.push_str("中文");
        }
        let meta = Metadata::with_content_type("text/html");
        let (id, view) = reg.render_auto(html.as_bytes(), &meta);
        assert_eq!(id, "xml_html", "{padding}");
        assert!(view.description.contains("first 2048 KiB"));
    }
}

#[test]
fn msgpack_reads_every_kind_of_value() {
    let reg = Registry::builtin();
    let data = [
        &[0x8b][..],                                       // map of 11
        &[0xa1, b'i', 0xd1, 0xff, 0x00],                   // int16 -256
        &[0xa1, b'n', 0xe0],                               // -32
        &[0xa1, b'u', 0xcf, 0, 0, 0, 1, 0, 0, 0, 0],       // uint64
        &[0xa1, b'f', 0xca, 0x3f, 0xc0, 0, 0],             // 1.5
        &[0xa1, b'd', 0xcb, 0xbf, 0xe0, 0, 0, 0, 0, 0, 0], // -0.5
        &[0xa1, b'b', 0xc4, 2, 0xab, 0xcd],                // bin
        &[0xa1, b'x', 0xd5, 1, 9, 9],                      // fixext 2
        &[0xa1, b'e', 0x90],                               // empty array
        &[0xa1, b's', 0xd9, 3, 0xe4, 0xb8, 0xad],          // str8
        &[0x92, 0x91, 1, 0x81, 1, 2, 0xc2],                // array as key
        &[7, 0x80],                                        // empty map
    ]
    .concat();
    let view = reg.render_by_id("msgpack", &data, &Metadata::default());
    insta::assert_snapshot!(view.unwrap().to_plain_text(), @r##"
    {
      "i": -256,
      "n": -32,
      "u": 4294967296,
      "f": 1.5,
      "d": -0.5,
      "b": 0xabcd,
      "x": ext(type=1, len=2),
      "e": [],
      "s": "中",
      <array:2>: false,
      7: {}
    }
    "##);
    let trailing = reg.render_by_id("msgpack", &[1, 2], &Metadata::default());
    assert!(
        trailing
            .unwrap_err()
            .to_string()
            .contains("trailing 1 byte")
    );
}
