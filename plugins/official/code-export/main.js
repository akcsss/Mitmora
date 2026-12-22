// Code & Collection Export: "Copy as" code generators and collection exporters.
//
// Bodies arrive decoded from their Content-Encoding, so the generated code sends them plain
// and leaves compression, length and connection headers to the client library.

// Headers the client library sets itself (or that no longer match the decoded body).
const MANAGED_HEADERS = new Set([
  "host", "content-length", "connection", "keep-alive", "proxy-connection", "transfer-encoding",
  "upgrade", "te", "trailer", "expect", "accept-encoding", "content-encoding",
]);
// Bodies larger than this are left out of the code with a note, to keep it usable.
const MAX_INLINE_BODY = 256 * 1024;
// Flows exported in one collection.
const MAX_EXPORTED = 1000;
const STANDARD_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);

// ---------------------------------------------------------------------------------------------
// Request model

/** The parts of a flow the generators need: method, URL, sendable headers and body. */
function requestOf(flow) {
  const request = flow.request || {};
  const method = String(request.method || flow.method || "GET").toUpperCase();
  const url = String(request.url || flow.url || "");
  const headers = (request.headers || [])
    .filter(([name]) => !name.startsWith(":") && !MANAGED_HEADERS.has(name.toLowerCase()));
  let body = null;
  const size = Number(request.bodySize) || 0;
  if (typeof request.bodyText === "string" && request.bodyText.length) {
    body = request.bodyText.length > MAX_INLINE_BODY
      ? { omitted: request.bodyText.length }
      : { text: request.bodyText };
  } else if (typeof request.bodyBase64 === "string" && request.bodyBase64.length) {
    body = request.bodyBase64.length > MAX_INLINE_BODY * 4 / 3
      ? { omitted: size }
      : { base64: request.bodyBase64 };
  } else if (size > 0) {
    body = { omitted: size };
  }
  return { method, url, headers, body };
}

function headerValue(headers, name) {
  const wanted = name.toLowerCase();
  const found = headers.find(([key]) => key.toLowerCase() === wanted);
  return found ? found[1] : null;
}

function withoutHeaders(headers, names) {
  const drop = new Set(names.map((name) => name.toLowerCase()));
  return headers.filter(([name]) => !drop.has(name.toLowerCase()));
}

/** Repeated headers folded into one value, for clients that keep headers in a map. */
function foldedHeaders(headers) {
  const order = [];
  const byName = new Map();
  for (const [name, value] of headers) {
    const key = name.toLowerCase();
    if (byName.has(key)) {
      const entry = byName.get(key);
      entry[1] += (key === "cookie" ? "; " : ", ") + value;
    } else {
      const entry = [name, value];
      byName.set(key, entry);
      order.push(entry);
    }
  }
  return order;
}

function omittedNote(body) {
  return "request body omitted (" + body.omitted + " bytes); load it from a file";
}

// ---------------------------------------------------------------------------------------------
// String literals

/** A double-quoted literal with C-style escapes; `unicode` formats a control character. */
function quoted(text, unicode, extra) {
  let out = "\"";
  for (const ch of String(text)) {
    const code = ch.codePointAt(0);
    if (ch === "\\") out += "\\\\";
    else if (ch === "\"") out += "\\\"";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (code < 0x20 || code === 0x7f || code === 0x2028 || code === 0x2029) out += unicode(code);
    else if (extra && extra[ch]) out += extra[ch];
    else out += ch;
  }
  return out + "\"";
}

const hex4 = (code) => "\\u" + code.toString(16).padStart(4, "0");
const braced = (code) => "\\u{" + code.toString(16) + "}";

const js = (text) => quoted(text, hex4);
const py = (text) => quoted(text, hex4);
const go = (text) => quoted(text, hex4);
const java = (text) => quoted(text, hex4);
const csharp = (text) => quoted(text, hex4);
const kotlin = (text) => quoted(text, hex4, { $: "\\$" });
const rust = (text) => quoted(text, braced);
const swift = (text) => quoted(text, braced);
/** PHP and PowerShell single-quoted literals. To PowerShell curly quotes end them as well. */
const php = (text) => "'" + String(text).replace(/\\/g, "\\\\").replace(/'/g, "\\'") + "'";
const ps = (text) => "'" + String(text).replace(/['\u2018-\u201b]/g, "$&$&") + "'";
/** A POSIX shell single-quoted word. */
const sh = (text) => "'" + String(text).replace(/'/g, "'\"'\"'") + "'";

// ---------------------------------------------------------------------------------------------
// Code generators

function axios(flow) {
  const r = requestOf(flow);
  const lines = ["import axios from \"axios\";", ""];
  if (r.body && r.body.omitted) lines.push("// " + omittedNote(r.body));
  lines.push("const response = await axios.request({");
  lines.push("  method: " + js(r.method.toLowerCase()) + ",");
  lines.push("  url: " + js(r.url) + ",");
  const headers = foldedHeaders(r.headers);
  if (headers.length) {
    lines.push("  headers: {");
    for (const [name, value] of headers) lines.push("    " + js(name) + ": " + js(value) + ",");
    lines.push("  },");
  }
  if (r.body && r.body.text !== undefined) lines.push("  data: " + js(r.body.text) + ",");
  if (r.body && r.body.base64) lines.push("  data: Buffer.from(" + js(r.body.base64) + ", \"base64\"),");
  lines.push("  // Return non-2xx responses instead of throwing.");
  lines.push("  validateStatus: () => true,");
  lines.push("});");
  lines.push("console.log(response.status);");
  lines.push("console.log(response.data);");
  return lines.join("\n");
}

function httpx(flow) {
  const r = requestOf(flow);
  const lines = [];
  if (r.body && r.body.base64) lines.push("import base64", "");
  lines.push("import httpx", "");
  if (r.body && r.body.omitted) lines.push("# " + omittedNote(r.body));
  lines.push("response = httpx.request(");
  lines.push("    " + py(r.method) + ",");
  lines.push("    " + py(r.url) + ",");
  const headers = r.headers;
  if (headers.length) {
    // A list of pairs keeps repeated headers.
    lines.push("    headers=[");
    for (const [name, value] of headers) lines.push("        (" + py(name) + ", " + py(value) + "),");
    lines.push("    ],");
  }
  if (r.body && r.body.text !== undefined) lines.push("    content=" + py(r.body.text) + ",");
  if (r.body && r.body.base64) lines.push("    content=base64.b64decode(" + py(r.body.base64) + "),");
  lines.push(")");
  lines.push("print(response.status_code)");
  lines.push("print(response.text)");
  return lines.join("\n");
}

function goNetHttp(flow) {
  const r = requestOf(flow);
  const imports = new Set(["fmt", "io", "net/http"]);
  const body = [];
  let reader = "nil";
  if (r.body && r.body.text !== undefined) {
    imports.add("strings");
    reader = "strings.NewReader(" + go(r.body.text) + ")";
  } else if (r.body && r.body.base64) {
    imports.add("bytes");
    imports.add("encoding/base64");
    body.push(
      "\tpayload, err := base64.StdEncoding.DecodeString(" + go(r.body.base64) + ")",
      "\tif err != nil {",
      "\t\tpanic(err)",
      "\t}",
    );
    reader = "bytes.NewReader(payload)";
  } else if (r.body && r.body.omitted) {
    body.push("\t// " + omittedNote(r.body));
  }
  const lines = ["package main", "", "import ("];
  for (const name of [...imports].sort()) lines.push("\t" + go(name));
  lines.push(")", "", "func main() {", ...body);
  lines.push("\treq, err := http.NewRequest(" + go(r.method) + ", " + go(r.url) + ", " + reader + ")");
  lines.push("\tif err != nil {", "\t\tpanic(err)", "\t}");
  for (const [name, value] of r.headers) {
    lines.push("\treq.Header.Add(" + go(name) + ", " + go(value) + ")");
  }
  lines.push(
    "\tresp, err := http.DefaultClient.Do(req)",
    "\tif err != nil {",
    "\t\tpanic(err)",
    "\t}",
    "\tdefer resp.Body.Close()",
    "\tdata, err := io.ReadAll(resp.Body)",
    "\tif err != nil {",
    "\t\tpanic(err)",
    "\t}",
    "\tfmt.Println(resp.Status)",
    "\tfmt.Println(string(data))",
    "}",
  );
  return lines.join("\n");
}

function javaHttpClient(flow) {
  const r = requestOf(flow);
  let publisher = "HttpRequest.BodyPublishers.noBody()";
  if (r.body && r.body.text !== undefined) {
    publisher = "HttpRequest.BodyPublishers.ofString(" + java(r.body.text) + ")";
  } else if (r.body && r.body.base64) {
    publisher = "HttpRequest.BodyPublishers.ofByteArray(Base64.getDecoder().decode("
      + java(r.body.base64) + "))";
  }
  const lines = [
    "import java.net.URI;",
    "import java.net.http.HttpClient;",
    "import java.net.http.HttpRequest;",
    "import java.net.http.HttpResponse;",
  ];
  if (r.body && r.body.base64) lines.push("import java.util.Base64;");
  lines.push(
    "",
    "public class Main {",
    "    public static void main(String[] args) throws Exception {",
    "        HttpClient client = HttpClient.newHttpClient();",
  );
  if (r.body && r.body.omitted) lines.push("        // " + omittedNote(r.body));
  lines.push(
    "        HttpRequest request = HttpRequest.newBuilder()",
    "                .uri(URI.create(" + java(r.url) + "))",
  );
  for (const [name, value] of r.headers) {
    lines.push("                .header(" + java(name) + ", " + java(value) + ")");
  }
  lines.push(
    "                .method(" + java(r.method) + ", " + publisher + ")",
    "                .build();",
    "        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());",
    "        System.out.println(response.statusCode());",
    "        System.out.println(response.body());",
    "    }",
    "}",
  );
  return lines.join("\n");
}

function okhttp(flow) {
  const r = requestOf(flow);
  const contentType = headerValue(r.headers, "content-type");
  const mediaType = contentType ? kotlin(contentType) + ".toMediaTypeOrNull()" : "null";
  // OkHttp refuses a body on GET and HEAD and requires one on POST, PUT and PATCH.
  const forbidsBody = r.method === "GET" || r.method === "HEAD";
  const requiresBody = r.method === "POST" || r.method === "PUT" || r.method === "PATCH";
  let body = "null";
  const notes = [];
  if (r.body && r.body.omitted) notes.push("// " + omittedNote(r.body));
  if (forbidsBody && r.body) {
    notes.push("// OkHttp does not send a body with " + r.method + "; it was left out.");
  } else if (r.body && r.body.text !== undefined) {
    body = kotlin(r.body.text) + ".toRequestBody(" + mediaType + ")";
  } else if (r.body && r.body.base64) {
    body = "Base64.getDecoder().decode(" + kotlin(r.body.base64) + ").toRequestBody(" + mediaType + ")";
  }
  if (body === "null" && requiresBody) body = "ByteArray(0).toRequestBody(" + mediaType + ")";
  const headers = body === "null" ? r.headers : withoutHeaders(r.headers, ["content-type"]);
  const lines = [];
  if (r.body && r.body.base64 && !forbidsBody) lines.push("import java.util.Base64");
  if (contentType) lines.push("import okhttp3.MediaType.Companion.toMediaTypeOrNull");
  lines.push("import okhttp3.OkHttpClient", "import okhttp3.Request");
  if (body !== "null") lines.push("import okhttp3.RequestBody.Companion.toRequestBody");
  lines.push("", "fun main() {", "    val client = OkHttpClient()");
  for (const note of notes) lines.push("    " + note);
  lines.push("    val request = Request.Builder()", "        .url(" + kotlin(r.url) + ")");
  lines.push("        .method(" + kotlin(r.method) + ", " + body + ")");
  for (const [name, value] of headers) {
    lines.push("        .addHeader(" + kotlin(name) + ", " + kotlin(value) + ")");
  }
  lines.push(
    "        .build()",
    "    client.newCall(request).execute().use { response ->",
    "        println(response.code)",
    "        println(response.body?.string())",
    "    }",
    "}",
  );
  return lines.join("\n");
}

// Headers .NET keeps on HttpContent rather than on the request.
const CONTENT_HEADERS = new Set([
  "content-type", "content-language", "content-disposition", "content-location", "content-md5",
  "content-range", "expires", "last-modified", "allow",
]);

function csharpHttpClient(flow) {
  const r = requestOf(flow);
  const lines = ["using System;", "using System.Net.Http;", ""];
  if (r.body && r.body.omitted) lines.push("// " + omittedNote(r.body));
  lines.push(
    "using var client = new HttpClient();",
    "using var request = new HttpRequestMessage(new HttpMethod(" + csharp(r.method) + "), "
      + csharp(r.url) + ");",
  );
  const contentHeaders = [];
  for (const [name, value] of r.headers) {
    if (CONTENT_HEADERS.has(name.toLowerCase())) contentHeaders.push([name, value]);
    else lines.push("request.Headers.TryAddWithoutValidation(" + csharp(name) + ", " + csharp(value) + ");");
  }
  let content = null;
  if (r.body && r.body.text !== undefined) content = "new StringContent(" + csharp(r.body.text) + ")";
  else if (r.body && r.body.base64) {
    content = "new ByteArrayContent(Convert.FromBase64String(" + csharp(r.body.base64) + "))";
  } else if (contentHeaders.length) content = "new ByteArrayContent(Array.Empty<byte>())";
  if (content) {
    lines.push("request.Content = " + content + ";");
    // StringContent adds its own Content-Type; the captured one replaces it.
    lines.push("request.Content.Headers.Clear();");
    for (const [name, value] of contentHeaders) {
      lines.push("request.Content.Headers.TryAddWithoutValidation(" + csharp(name) + ", " + csharp(value) + ");");
    }
  }
  lines.push(
    "using var response = await client.SendAsync(request);",
    "Console.WriteLine((int)response.StatusCode);",
    "Console.WriteLine(await response.Content.ReadAsStringAsync());",
  );
  return lines.join("\n");
}

function reqwest(flow) {
  const r = requestOf(flow);
  const method = STANDARD_METHODS.has(r.method)
    ? "reqwest::Method::" + r.method
    : "reqwest::Method::from_bytes(" + rust(r.method) + ".as_bytes())?";
  const lines = ["// Cargo.toml: reqwest = { version = \"0.12\", features = [\"blocking\"] }"];
  if (r.body && r.body.base64) lines.push("//             base64 = \"0.22\"", "use base64::Engine as _;");
  lines.push("", "fn main() -> Result<(), Box<dyn std::error::Error>> {");
  if (r.body && r.body.omitted) lines.push("    // " + omittedNote(r.body));
  lines.push(
    "    let client = reqwest::blocking::Client::new();",
    "    let response = client",
    "        .request(" + method + ", " + rust(r.url) + ")",
  );
  for (const [name, value] of r.headers) lines.push("        .header(" + rust(name) + ", " + rust(value) + ")");
  if (r.body && r.body.text !== undefined) lines.push("        .body(" + rust(r.body.text) + ")");
  if (r.body && r.body.base64) {
    lines.push("        .body(base64::engine::general_purpose::STANDARD.decode(" + rust(r.body.base64) + ")?)");
  }
  lines.push(
    "        .send()?;",
    "    println!(\"{}\", response.status());",
    "    println!(\"{}\", response.text()?);",
    "    Ok(())",
    "}",
  );
  return lines.join("\n");
}

function phpCurl(flow) {
  const r = requestOf(flow);
  const lines = ["<?php", ""];
  if (r.body && r.body.omitted) lines.push("// " + omittedNote(r.body));
  lines.push("$ch = curl_init();", "curl_setopt_array($ch, [");
  lines.push("    CURLOPT_URL => " + php(r.url) + ",");
  if (r.method === "HEAD") lines.push("    CURLOPT_NOBODY => true,");
  else lines.push("    CURLOPT_CUSTOMREQUEST => " + php(r.method) + ",");
  if (r.headers.length) {
    lines.push("    CURLOPT_HTTPHEADER => [");
    for (const [name, value] of r.headers) lines.push("        " + php(name + ": " + value) + ",");
    lines.push("    ],");
  }
  if (r.body && r.body.text !== undefined) lines.push("    CURLOPT_POSTFIELDS => " + php(r.body.text) + ",");
  if (r.body && r.body.base64) lines.push("    CURLOPT_POSTFIELDS => base64_decode(" + php(r.body.base64) + "),");
  lines.push(
    "    CURLOPT_RETURNTRANSFER => true,",
    "]);",
    "$response = curl_exec($ch);",
    "if ($response === false) {",
    "    throw new RuntimeException(curl_error($ch));",
    "}",
    "echo curl_getinfo($ch, CURLINFO_RESPONSE_CODE), PHP_EOL;",
    "echo $response, PHP_EOL;",
    "curl_close($ch);",
  );
  return lines.join("\n");
}

function swiftUrlSession(flow) {
  const r = requestOf(flow);
  const lines = ["import Foundation", ""];
  if (r.body && r.body.omitted) lines.push("// " + omittedNote(r.body));
  lines.push(
    "var request = URLRequest(url: URL(string: " + swift(r.url) + ")!)",
    "request.httpMethod = " + swift(r.method),
  );
  for (const [name, value] of r.headers) {
    lines.push("request.addValue(" + swift(value) + ", forHTTPHeaderField: " + swift(name) + ")");
  }
  if (r.body && r.body.text !== undefined) lines.push("request.httpBody = Data(" + swift(r.body.text) + ".utf8)");
  if (r.body && r.body.base64) lines.push("request.httpBody = Data(base64Encoded: " + swift(r.body.base64) + ")!");
  lines.push(
    "",
    "let (data, response) = try await URLSession.shared.data(for: request)",
    "print((response as? HTTPURLResponse)?.statusCode ?? 0)",
    "print(String(decoding: data, as: UTF8.self))",
  );
  return lines.join("\n");
}

function powershell(flow) {
  const r = requestOf(flow);
  // Windows PowerShell only accepts these through their own parameters.
  const contentType = headerValue(r.headers, "content-type");
  const userAgent = headerValue(r.headers, "user-agent");
  const headers = foldedHeaders(withoutHeaders(r.headers, ["content-type", "user-agent"]));
  const lines = [];
  if (r.body && r.body.omitted) lines.push("# " + omittedNote(r.body));
  const args = ["-Uri " + ps(r.url)];
  args.push(STANDARD_METHODS.has(r.method) ? "-Method " + ps(r.method) : "-CustomMethod " + ps(r.method));
  if (headers.length) {
    lines.push("$headers = @{");
    for (const [name, value] of headers) lines.push("    " + ps(name) + " = " + ps(value));
    lines.push("}");
    args.push("-Headers $headers");
  }
  if (r.body && r.body.text !== undefined) {
    lines.push("$body = " + ps(r.body.text));
    args.push("-Body $body");
  } else if (r.body && r.body.base64) {
    lines.push("$body = [Convert]::FromBase64String(" + ps(r.body.base64) + ")");
    args.push("-Body $body");
  }
  if (contentType) args.push("-ContentType " + ps(contentType));
  if (userAgent) args.push("-UserAgent " + ps(userAgent));
  lines.push("$response = Invoke-WebRequest " + args.join(" "));
  lines.push("$response.StatusCode", "$response.Content");
  return lines.join("\n");
}

function httpie(flow) {
  const r = requestOf(flow);
  const lines = [];
  let prefix = "http";
  if (r.body && r.body.omitted) lines.push("# " + omittedNote(r.body));
  if (r.body && r.body.text !== undefined) prefix = "http --raw " + sh(r.body.text);
  if (r.body && r.body.base64) prefix = "printf %s " + sh(r.body.base64) + " | base64 -d | http";
  const words = [prefix + " " + sh(r.method) + " " + sh(r.url)];
  for (const [name, value] of r.headers) {
    // `Name;` sends a header with an empty value, and `Name:@path` the contents of a file.
    words.push(sh(value === "" ? name + ";" : name + ":" + value.replace(/^@/, "\\@")));
  }
  lines.push(words.join(" \\\n  "));
  return lines.join("\n");
}

mitmora.onCodeGenerator("axios", axios);
mitmora.onCodeGenerator("httpx", httpx);
mitmora.onCodeGenerator("go", goNetHttp);
mitmora.onCodeGenerator("java", javaHttpClient);
mitmora.onCodeGenerator("okhttp", okhttp);
mitmora.onCodeGenerator("csharp", csharpHttpClient);
mitmora.onCodeGenerator("reqwest", reqwest);
mitmora.onCodeGenerator("php", phpCurl);
mitmora.onCodeGenerator("swift", swiftUrlSession);
mitmora.onCodeGenerator("powershell", powershell);
mitmora.onCodeGenerator("httpie", httpie);

// ---------------------------------------------------------------------------------------------
// Collections

/** Splits a URL without the (missing) URL global; query values stay percent-encoded. */
function parseUrl(url) {
  const match = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(?:\?([^#]*))?/i.exec(url);
  if (!match) return { protocol: "", host: "", port: "", path: [], query: [] };
  const authority = match[2].replace(/^.*@/, "");
  const portMatch = /^(\[[^\]]*\]|[^:]*)(?::(\d+))?$/.exec(authority);
  const query = match[4] === undefined ? [] : match[4].split("&").filter(Boolean).map((part) => {
    const eq = part.indexOf("=");
    return eq < 0 ? { key: part, value: null } : { key: part.slice(0, eq), value: part.slice(eq + 1) };
  });
  return {
    protocol: match[1].toLowerCase(),
    host: portMatch ? portMatch[1] : authority,
    port: portMatch && portMatch[2] ? portMatch[2] : "",
    path: match[3].split("/").filter((segment) => segment !== ""),
    query,
  };
}

/** Exported HTTP flows, in the order given, with the bodies the format needs. */
function exportedFlows(flowIds, bodies) {
  const flows = [];
  for (const id of flowIds.slice(0, MAX_EXPORTED)) {
    const flow = mitmora.flows.get(id, { body: bodies });
    if (flow && flow.type === "http" && flow.request) flows.push(flow);
  }
  return flows;
}

function requestName(flow) {
  const parts = parseUrl(flow.request.url);
  const path = "/" + parts.path.join("/");
  const name = flow.request.method + " " + path;
  return name.length > 80 ? name.slice(0, 79) + "…" : name;
}

/** Whether the flows go to more than one host, so collections get a folder per host. */
function hostFolders(flows) {
  const hosts = new Set(flows.map((flow) => flow.host || parseUrl(flow.request.url).host));
  return hosts.size > 1;
}

function language(contentType) {
  const type = String(contentType || "").toLowerCase();
  if (type.includes("json")) return "json";
  if (type.includes("xml")) return "xml";
  if (type.includes("html")) return "html";
  if (type.includes("javascript")) return "javascript";
  return "text";
}

function postmanBody(r) {
  if (!r.body) return undefined;
  if (r.body.text !== undefined) {
    return {
      mode: "raw",
      raw: r.body.text,
      options: { raw: { language: language(headerValue(r.headers, "content-type")) } },
    };
  }
  return undefined;
}

function postmanItem(flow) {
  const r = requestOf(flow);
  const parts = parseUrl(r.url);
  const url = { raw: r.url, protocol: parts.protocol, host: parts.host.split("."), path: parts.path };
  if (parts.port) url.port = parts.port;
  if (parts.query.length) url.query = parts.query;
  const request = {
    method: r.method,
    header: r.headers.map(([key, value]) => ({ key, value })),
    url,
  };
  const body = postmanBody(r);
  if (body) request.body = body;
  if (r.body && body === undefined) {
    request.description = r.body.omitted
      ? "Request body omitted (" + r.body.omitted + " bytes)."
      : "Binary request body omitted.";
  }
  const item = { name: requestName(flow), request };
  const response = flow.response;
  if (response) {
    const example = {
      name: response.statusCode + " " + (response.reason || ""),
      originalRequest: request,
      status: response.reason || "",
      code: response.statusCode,
      header: (response.headers || []).map(([key, value]) => ({ key, value })),
    };
    if (typeof response.bodyText === "string") {
      example.body = response.bodyText;
      example._postman_previewlanguage = language(headerValue(response.headers || [], "content-type"));
    }
    item.response = [example];
  }
  return item;
}

function grouped(flows, makeItem, folder) {
  if (!hostFolders(flows)) return flows.map(makeItem);
  const groups = new Map();
  for (const flow of flows) {
    const host = flow.host || parseUrl(flow.request.url).host;
    if (!groups.has(host)) groups.set(host, []);
    groups.get(host).push(makeItem(flow));
  }
  return [...groups].map(([host, items]) => folder(host, items));
}

function postman({ flowIds }) {
  const flows = exportedFlows(flowIds, "all");
  const collection = {
    info: {
      name: "Mitmora export",
      description: "Exported from Mitmora (" + flows.length + " requests).",
      schema: "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
    },
    item: grouped(flows, postmanItem, (name, item) => ({ name, item })),
  };
  return {
    text: JSON.stringify(collection, null, 2),
    filename: "mitmora.postman_collection.json",
    mimeType: "application/json",
  };
}

function insomnia({ flowIds }) {
  const flows = exportedFlows(flowIds, "request");
  const workspace = "wrk_mitmora";
  const resources = [{ _id: workspace, _type: "workspace", name: "Mitmora export", parentId: null }];
  const folders = new Map();
  const byHost = hostFolders(flows);
  flows.forEach((flow, index) => {
    let parentId = workspace;
    if (byHost) {
      const host = flow.host || parseUrl(flow.request.url).host;
      if (!folders.has(host)) {
        const id = "fld_mitmora_" + (folders.size + 1);
        folders.set(host, id);
        resources.push({ _id: id, _type: "request_group", parentId: workspace, name: host });
      }
      parentId = folders.get(host);
    }
    const r = requestOf(flow);
    const resource = {
      _id: "req_mitmora_" + (index + 1),
      _type: "request",
      parentId,
      name: requestName(flow),
      method: r.method,
      url: r.url,
      headers: r.headers.map(([name, value]) => ({ name, value })),
      body: {},
    };
    if (r.body && r.body.text !== undefined) {
      resource.body = { mimeType: headerValue(r.headers, "content-type") || "text/plain", text: r.body.text };
    } else if (r.body) {
      resource.description = r.body.omitted
        ? "Request body omitted (" + r.body.omitted + " bytes)."
        : "Binary request body omitted.";
    }
    resources.push(resource);
  });
  const document = {
    _type: "export",
    __export_format: 4,
    __export_date: new Date().toISOString(),
    __export_source: "mitmora",
    resources,
  };
  return {
    text: JSON.stringify(document, null, 2),
    filename: "mitmora.insomnia.json",
    mimeType: "application/json",
  };
}

function httpFile({ flowIds }) {
  const flows = exportedFlows(flowIds, "request");
  const blocks = flows.map((flow) => {
    const r = requestOf(flow);
    const lines = ["### " + requestName(flow).replace(/[\r\n]/g, " ")];
    lines.push(r.method + " " + r.url + " HTTP/1.1");
    for (const [name, value] of r.headers) lines.push(name + ": " + value);
    if (r.body && r.body.text !== undefined) {
      lines.push("", r.body.text);
    } else if (r.body) {
      lines.push("", "# " + (r.body.omitted ? omittedNote(r.body) : "binary request body omitted"));
    }
    return lines.join("\n");
  });
  return {
    text: blocks.join("\n\n") + "\n",
    filename: "mitmora.http",
    mimeType: "text/plain",
  };
}

mitmora.onExporter("postman", postman);
mitmora.onExporter("insomnia", insomnia);
mitmora.onExporter("http", httpFile);
