#![allow(
    clippy::unwrap_used,
    reason = "integration tests and their helpers fail by panicking"
)]

use mitmora_contentview::{Metadata, Registry, TokenKind};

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
