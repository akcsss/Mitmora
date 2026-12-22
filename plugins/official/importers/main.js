// Import from Other Tools: Fiddler .saz, Charles .chlsj, Postman / Insomnia collections and
// .http files, turned into Mitmora flows.

const MAX_FLOWS = 5000;

// ---------------------------------------------------------------------------------------------
// Bytes

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_INDEX = (() => {
  const index = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64.length; i++) index[B64.charCodeAt(i)] = i;
  return index;
})();

function fromBase64(text) {
  const clean = String(text).replace(/[\s=]/g, "");
  const out = new Uint8Array(Math.floor((clean.length * 3) / 4));
  let bits = 0, value = 0, pos = 0;
  for (let i = 0; i < clean.length; i++) {
    const code = clean.charCodeAt(i);
    const digit = code < 128 ? B64_INDEX[code] : -1;
    if (digit < 0) throw new Error("invalid base64");
    value = (value << 6) | digit;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[pos++] = (value >> bits) & 0xff;
    }
  }
  return out.subarray(0, pos);
}

function toBase64(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | ((bytes[i + 1] || 0) << 8) | (bytes[i + 2] || 0);
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63];
    out += i + 1 < bytes.length ? B64[(n >> 6) & 63] : "=";
    out += i + 2 < bytes.length ? B64[n & 63] : "=";
  }
  return out;
}

/** Latin-1 view of bytes, for ASCII protocol text such as HTTP heads and ZIP names. */
function latin1(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 8192) out += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
  return out;
}

function utf8(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length;) {
    const b = bytes[i];
    let code = b, extra = 0;
    if (b >= 0xf0) { code = b & 7; extra = 3; } else if (b >= 0xe0) { code = b & 15; extra = 2; } else if (b >= 0xc0) { code = b & 31; extra = 1; }
    for (let k = 1; k <= extra; k++) code = (code << 6) | ((bytes[i + k] || 0) & 63);
    out += String.fromCodePoint(code > 0x10ffff ? 0xfffd : code);
    i += extra + 1;
  }
  return out;
}

function inputText(input) {
  if (typeof input.text === "string") return input.text;
  if (input.base64) return utf8(fromBase64(input.base64));
  return "";
}

function indexOf(bytes, pattern, from) {
  outer: for (let i = from || 0; i <= bytes.length - pattern.length; i++) {
    for (let k = 0; k < pattern.length; k++) if (bytes[i + k] !== pattern[k]) continue outer;
    return i;
  }
  return -1;
}

// ---------------------------------------------------------------------------------------------
// Fiddler .saz (a ZIP of raw/NN_c.txt, NN_s.txt and NN_m.xml per session)

function readZip(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let eocd = -1;
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 65557); i--) {
    if (view.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("not a ZIP archive");
  const count = view.getUint16(eocd + 10, true);
  let pos = view.getUint32(eocd + 16, true);
  const entries = new Map();
  for (let n = 0; n < count; n++) {
    if (view.getUint32(pos, true) !== 0x02014b50) throw new Error("broken ZIP directory");
    const method = view.getUint16(pos + 10, true);
    const compressed = view.getUint32(pos + 20, true);
    const nameLength = view.getUint16(pos + 28, true);
    const extraLength = view.getUint16(pos + 30, true);
    const commentLength = view.getUint16(pos + 32, true);
    const offset = view.getUint32(pos + 42, true);
    const name = latin1(bytes.subarray(pos + 46, pos + 46 + nameLength)).replace(/\\/g, "/");
    entries.set(name, { method, compressed, offset });
    pos += 46 + nameLength + extraLength + commentLength;
  }
  return {
    names: [...entries.keys()],
    read(name) {
      const entry = entries.get(name);
      if (!entry) return null;
      const local = entry.offset;
      if (view.getUint32(local, true) !== 0x04034b50) throw new Error("broken ZIP entry");
      const start = local + 30 + view.getUint16(local + 26, true) + view.getUint16(local + 28, true);
      const data = bytes.subarray(start, start + entry.compressed);
      if (entry.method === 0) return data;
      if (entry.method === 8) return fromBase64(mitmora.encoding.deflateDecompress(toBase64(data)));
      throw new Error("unsupported ZIP compression " + entry.method);
    },
  };
}

function dechunk(body) {
  const parts = [];
  let pos = 0, total = 0;
  while (pos < body.length) {
    const lineEnd = indexOf(body, [13, 10], pos);
    if (lineEnd < 0) break;
    const size = parseInt(latin1(body.subarray(pos, lineEnd)).split(";")[0].trim(), 16);
    if (!Number.isFinite(size) || size === 0) break;
    parts.push(body.subarray(lineEnd + 2, lineEnd + 2 + size));
    total += size;
    pos = lineEnd + 2 + size + 2;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
}

/** Splits a raw HTTP message into its start line, headers and body bytes. */
function parseRawHttp(bytes) {
  let split = indexOf(bytes, [13, 10, 13, 10], 0);
  let gap = 4;
  if (split < 0) { split = indexOf(bytes, [10, 10], 0); gap = 2; }
  const head = latin1(split < 0 ? bytes : bytes.subarray(0, split));
  let body = split < 0 ? new Uint8Array(0) : bytes.subarray(split + gap);
  const lines = head.split(/\r?\n/);
  const start = lines.shift() || "";
  const headers = [];
  for (const line of lines) {
    const colon = line.indexOf(":");
    if (colon > 0) headers.push([line.slice(0, colon).trim(), utf8(fromLatin1(line.slice(colon + 1).trim()))]);
  }
  const encoding = header(headers, "transfer-encoding");
  if (encoding && /chunked/i.test(encoding)) {
    body = dechunk(body);
    const kept = headers.filter(([name]) => name.toLowerCase() !== "transfer-encoding");
    headers.length = 0;
    headers.push(...kept);
  }
  return { start, headers, body };
}

function fromLatin1(text) {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i) & 0xff;
  return out;
}

function header(headers, name) {
  const wanted = name.toLowerCase();
  const found = headers.find(([key]) => key.toLowerCase() === wanted);
  return found ? found[1] : null;
}

function xmlAttr(xml, name) {
  const match = new RegExp(name + "=\"([^\"]*)\"").exec(xml);
  return match ? match[1].replace(/&quot;/g, "\"").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&") : null;
}

function sessionFlag(xml, name) {
  const match = new RegExp("<SessionFlag N=\"" + name + "\" V=\"([^\"]*)\"").exec(xml);
  return match ? match[1].replace(/&quot;/g, "\"").replace(/&amp;/g, "&") : null;
}

function importSaz(input) {
  const zip = readZip(fromBase64(input.base64 || ""));
  const sessions = new Map();
  for (const name of zip.names) {
    const match = /^raw\/(\d+)_([csm])\.(txt|xml)$/i.exec(name);
    if (!match) continue;
    if (!sessions.has(match[1])) sessions.set(match[1], {});
    sessions.get(match[1])[match[2].toLowerCase()] = name;
  }
  const flows = [];
  for (const [, files] of [...sessions].sort((a, b) => Number(a[0]) - Number(b[0]))) {
    if (!files.c || flows.length >= MAX_FLOWS) continue;
    const request = parseRawHttp(zip.read(files.c));
    const [method, target] = request.start.split(" ");
    if (!method || !target || method === "CONNECT") continue;
    let url = target;
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(url)) {
      const host = header(request.headers, "host") || "";
      url = (/:80$/.test(host) ? "http://" : "https://") + host + target;
    }
    const flow = { method, url, requestHeaders: request.headers };
    if (request.body.length) flow.requestBodyBase64 = toBase64(request.body);
    if (files.s) {
      const response = parseRawHttp(zip.read(files.s));
      const status = /^HTTP\/[\d.]+\s+(\d{3})\s*(.*)$/.exec(response.start);
      if (status) {
        flow.statusCode = Number(status[1]);
        flow.reason = status[2];
        flow.responseHeaders = response.headers;
        if (response.body.length) flow.responseBodyBase64 = toBase64(response.body);
      }
    }
    if (files.m) {
      const xml = latin1(zip.read(files.m));
      const started = Date.parse(xmlAttr(xml, "ClientBeginRequest") || "");
      if (Number.isFinite(started)) flow.timestamp = started / 1000;
      const comment = sessionFlag(xml, "ui-comments");
      if (comment) flow.comment = comment;
    }
    flows.push(flow);
  }
  return flows;
}

// ---------------------------------------------------------------------------------------------
// Charles .chlsj (JSON session export)

function charlesHeaders(part) {
  const list = part && part.header && Array.isArray(part.header.headers) ? part.header.headers : [];
  return list.filter((h) => h && h.name).map((h) => [String(h.name), String(h.value == null ? "" : h.value)]);
}

function charlesBody(part, flow, prefix) {
  const body = part && part.body;
  if (!body) return;
  if (typeof body.encoded === "string" && body.encoded) flow[prefix + "BodyBase64"] = body.encoded.replace(/\s/g, "");
  else if (typeof body.text === "string" && body.text) flow[prefix + "BodyText"] = body.text;
}

function importCharles(input) {
  const data = JSON.parse(inputText(input));
  const items = Array.isArray(data) ? data : [data];
  const flows = [];
  for (const item of items.slice(0, MAX_FLOWS)) {
    if (!item || !item.host || !item.method || item.method === "CONNECT") continue;
    const scheme = item.scheme || "https";
    const port = item.actualPort || item.port;
    const defaultPort = (scheme === "https" && port === 443) || (scheme === "http" && port === 80);
    const url = scheme + "://" + item.host + (port && !defaultPort ? ":" + port : "") + (item.path || "/") + (item.query ? "?" + item.query : "");
    const flow = { method: item.method, url, requestHeaders: charlesHeaders(item.request) };
    charlesBody(item.request, flow, "request");
    const response = item.response;
    if (response && response.status) {
      flow.statusCode = Number(response.status);
      flow.responseHeaders = charlesHeaders(response);
      charlesBody(response, flow, "response");
    }
    const started = Date.parse(item.startTime || (item.times && item.times.start) || "");
    if (Number.isFinite(started)) flow.timestamp = started / 1000;
    if (item.notes) flow.comment = String(item.notes);
    flows.push(flow);
  }
  return flows;
}

// ---------------------------------------------------------------------------------------------
// Postman and Insomnia collections

function substitute(text, variables) {
  return String(text == null ? "" : text).replace(/\{\{\s*(?:_\.)?([\w.-]+)\s*\}\}/g, (whole, name) =>
    Object.prototype.hasOwnProperty.call(variables, name) ? String(variables[name]) : whole);
}

function absolute(url) {
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : "https://" + url.replace(/^\/+/, "");
}

function formEncode(pairs) {
  return pairs.map(([k, v]) => encodeURIComponent(k) + "=" + encodeURIComponent(v)).join("&");
}

function postmanBody(body, variables, headers) {
  if (!body || body.disabled) return null;
  const setType = (type) => {
    if (!header(headers, "content-type")) headers.push(["Content-Type", type]);
  };
  if (body.mode === "raw") return substitute(body.raw, variables);
  if (body.mode === "urlencoded") {
    setType("application/x-www-form-urlencoded");
    return formEncode((body.urlencoded || []).filter((p) => !p.disabled).map((p) => [substitute(p.key, variables), substitute(p.value, variables)]));
  }
  if (body.mode === "graphql" && body.graphql) {
    setType("application/json");
    let variablesValue = body.graphql.variables;
    try { variablesValue = variablesValue ? JSON.parse(variablesValue) : undefined; } catch (_) { /* keep text */ }
    return JSON.stringify({ query: body.graphql.query, variables: variablesValue });
  }
  if (body.mode === "formdata") {
    const boundary = "----MitmoraImport" + Math.random().toString(16).slice(2);
    setType("multipart/form-data; boundary=" + boundary);
    const parts = (body.formdata || []).filter((p) => !p.disabled && p.type !== "file")
      .map((p) => "--" + boundary + "\r\nContent-Disposition: form-data; name=\"" + substitute(p.key, variables).replace(/"/g, "%22") + "\"\r\n\r\n" + substitute(p.value, variables) + "\r\n");
    return parts.join("") + "--" + boundary + "--\r\n";
  }
  return null;
}

function postmanHeaders(list, variables) {
  return (Array.isArray(list) ? list : []).filter((h) => h && h.key && !h.disabled)
    .map((h) => [substitute(h.key, variables), substitute(h.value, variables)]);
}

function importPostman(data) {
  const variables = {};
  for (const v of data.variable || []) if (v && v.key) variables[v.key] = v.value;
  const flows = [];
  const walk = (items, folder) => {
    for (const item of items || []) {
      if (flows.length >= MAX_FLOWS) return;
      if (Array.isArray(item.item)) { walk(item.item, folder ? folder + " / " + item.name : item.name); continue; }
      const request = typeof item.request === "string" ? { url: item.request } : item.request;
      if (!request) continue;
      const rawUrl = typeof request.url === "string" ? request.url : request.url && request.url.raw;
      if (!rawUrl) continue;
      const headers = postmanHeaders(request.header, variables);
      const flow = {
        method: String(request.method || "GET").toUpperCase(),
        url: absolute(substitute(rawUrl, variables)),
        requestHeaders: headers,
        comment: (folder ? folder + " / " : "") + (item.name || ""),
      };
      const body = postmanBody(request.body, variables, headers);
      if (body) flow.requestBodyText = body;
      const example = Array.isArray(item.response) ? item.response[0] : null;
      if (example && example.code) {
        flow.statusCode = Number(example.code);
        flow.reason = example.status || "";
        flow.responseHeaders = postmanHeaders(example.header, variables);
        if (typeof example.body === "string" && example.body) flow.responseBodyText = example.body;
      }
      flows.push(flow);
    }
  };
  walk(data.item, "");
  return flows;
}

function importInsomnia(data) {
  const resources = Array.isArray(data.resources) ? data.resources : [];
  const variables = {};
  for (const resource of resources) {
    if (resource._type === "environment" && resource.data && typeof resource.data === "object") {
      Object.assign(variables, resource.data);
    }
  }
  const groups = new Map(resources.filter((r) => r._type === "request_group").map((r) => [r._id, r]));
  const folderOf = (parentId) => {
    const names = [];
    for (let group = groups.get(parentId); group && names.length < 20; group = groups.get(group.parentId)) names.unshift(group.name);
    return names.join(" / ");
  };
  const flows = [];
  for (const resource of resources) {
    if (resource._type !== "request" || !resource.url || flows.length >= MAX_FLOWS) continue;
    const headers = (resource.headers || []).filter((h) => h && h.name && !h.disabled)
      .map((h) => [substitute(h.name, variables), substitute(h.value, variables)]);
    const flow = {
      method: String(resource.method || "GET").toUpperCase(),
      url: absolute(substitute(resource.url, variables)),
      requestHeaders: headers,
    };
    const folder = folderOf(resource.parentId);
    flow.comment = (folder ? folder + " / " : "") + (resource.name || "");
    const body = resource.body || {};
    if (typeof body.text === "string" && body.text) {
      flow.requestBodyText = substitute(body.text, variables);
    } else if (Array.isArray(body.params) && body.params.length && /urlencoded/.test(body.mimeType || "")) {
      flow.requestBodyText = formEncode(body.params.filter((p) => !p.disabled).map((p) => [substitute(p.name, variables), substitute(p.value, variables)]));
    }
    if (body.mimeType && flow.requestBodyText && !header(headers, "content-type")) headers.push(["Content-Type", body.mimeType]);
    flows.push(flow);
  }
  return flows;
}

function importCollection(input) {
  const data = JSON.parse(inputText(input));
  if (data && data.info && Array.isArray(data.item)) return importPostman(data);
  if (data && data.__export_format) return importInsomnia(data);
  throw new Error("not a Postman (v2.x) or Insomnia (v4) collection");
}

// ---------------------------------------------------------------------------------------------
// .http files (VS Code REST Client, JetBrains HTTP Client)

const REQUEST_LINE = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT|[A-Z]{3,10})\s+(\S+)(?:\s+HTTP\/[\d.]+)?\s*$/;

function importHttpFile(input) {
  const variables = {};
  const flows = [];
  const blocks = inputText(input).replace(/\r\n/g, "\n").split(/^###.*$/m);
  for (const block of blocks) {
    const lines = block.split("\n");
    let i = 0;
    let method = null, url = null;
    for (; i < lines.length; i++) {
      const line = lines[i].trim();
      const variable = /^@([\w.-]+)\s*=\s*(.*)$/.exec(line);
      if (variable) { variables[variable[1]] = substitute(variable[2], variables); continue; }
      if (!line || line.startsWith("#") || line.startsWith("//")) continue;
      const request = REQUEST_LINE.exec(line);
      if (request) { method = request[1]; url = request[2]; }
      else if (/^(https?:\/\/|\{\{)/i.test(line)) { method = "GET"; url = line.split(/\s+/)[0]; }
      i++;
      break;
    }
    if (!url) continue;
    const headers = [];
    for (; i < lines.length && lines[i].trim(); i++) {
      const colon = lines[i].indexOf(":");
      if (colon > 0) headers.push([lines[i].slice(0, colon).trim(), substitute(lines[i].slice(colon + 1).trim(), variables)]);
    }
    // Comments end where the body starts: `#` and `//` lines may be Markdown or source code.
    const body = lines.slice(i + 1).join("\n").replace(/\s+$/, "");
    const flow = { method, url: absolute(substitute(url, variables)), requestHeaders: headers };
    if (body) flow.requestBodyText = substitute(body, variables);
    flows.push(flow);
    if (flows.length >= MAX_FLOWS) break;
  }
  return flows;
}

mitmora.onImporter("saz", importSaz);
mitmora.onImporter("chlsj", importCharles);
mitmora.onImporter("collection", importCollection);
mitmora.onImporter("http", importHttpFile);
