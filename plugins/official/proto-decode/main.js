// Protobuf & Binary Decoder: body codecs that turn binary payloads into readable JSON.
//
// Codecs run read-only on the inspection path, so the field names are read from storage when
// the plugin loads and whenever they are saved, never inside a codec.

const STRINGS = {
  en: {
    intro: "Protobuf has no field names on the wire, so fields show as numbers. Name them here, one per line: a field number path (parent.child) = name. Example:",
    names: "Field names",
    save: "Save",
    saved: (n) => "Saved " + n + " field name" + (n === 1 ? "" : "s"),
    invalid: (line) => "Not saved: cannot read line \"" + line + "\"",
  },
  zh: {
    intro: "Protobuf 线上数据没有字段名，字段按编号显示。可在这里命名，每行一个：字段号路径（父.子）= 名称。例如：",
    names: "字段名",
    save: "保存",
    saved: (n) => "已保存 " + n + " 个字段名",
    invalid: (line) => "未保存：无法识别这一行「" + line + "」",
  },
};

const EXAMPLE = "1 = id\n2 = user\n2.1 = name\n2.3 = email";
const MAX_INPUT = 256 * 1024;
const MAX_DEPTH = 32;
// The host gives a codec 100 ms and disables a plugin that needs longer several times in a row.
// This many items (fields, list entries) take half of that; reading 64 bytes takes as long as one.
const MAX_ITEMS = 10000;
const BYTES_PER_ITEM = 64;

let fieldNames = loadNames();

function strings(locale) {
  return String(locale || "").toLowerCase().startsWith("zh") ? STRINGS.zh : STRINGS.en;
}

/** Parses "path = name" lines into a map, or returns `{ error: line }`. */
function parseNames(text) {
  const names = {};
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, "").trim();
    if (!line) continue;
    const match = /^(\d+(?:\.\d+)*)\s*[=:]\s*([A-Za-z_$][\w$.-]{0,63})$/.exec(line);
    if (!match) return { error: raw.trim() };
    names[match[1]] = match[2];
  }
  return { names };
}

function loadNames() {
  try {
    const saved = mitmora.storage.get("names");
    return saved && typeof saved === "object" ? saved : {};
  } catch (_) {
    return {};
  }
}

// ---------------------------------------------------------------------------------------------
// Bytes

/** How many items a message of `bytes` may have. */
function itemsIn(bytes) {
  return MAX_ITEMS - bytes.length / BYTES_PER_ITEM;
}

/** Decodes Base64, also of several parts that were encoded one by one. */
function fromBase64(text) {
  const out = new Uint8Array(Math.ceil(text.length * 3 / 4));
  let length = 0;
  for (let start = 0; start < text.length;) {
    // A part ends with its padding, the last one possibly without.
    let end = text.indexOf("=", start) + 1 || text.length;
    while (text[end] === "=") end += 1;
    const part = Uint8Array.fromBase64(text.slice(start, end));
    out.set(part, length);
    length += part.length;
    start = end;
  }
  return out.subarray(0, length);
}

/** The bytes as a string of characters up to U+00FF. */
function toLatin1(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 8192) {
    out += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
  }
  return out;
}

/** Strict UTF-8 decoding; returns null for invalid sequences. */
function toUtf8(bytes) {
  const latin1 = toLatin1(bytes);
  if (!/[^\0-\x7f]/.test(latin1)) return latin1;
  try {
    return decodeURIComponent(escape(latin1));
  } catch (_) {
    return null;
  }
}

function inputBytes(input) {
  const base64 = input.bodyBase64 || mitmora.encoding.base64Encode(String(input.bodyText || ""));
  return fromBase64(base64);
}

// ---------------------------------------------------------------------------------------------
// Protobuf (schemaless)

/** Reads a varint: a number as far as that is exact, a BigInt above. */
function readVarint(bytes, state) {
  let result = 0;
  for (let i = 0, scale = 1; i < 7; i++, scale *= 128) {
    const b = nextByte(bytes, state);
    result += (b & 0x7f) * scale;
    if (b < 0x80) return result;
  }
  let big = BigInt(result);
  for (let shift = 49n; shift < 70n; shift += 7n) {
    const b = nextByte(bytes, state);
    big |= BigInt(b & 0x7f) << shift;
    if (b < 0x80) return big;
  }
  throw new Error("varint too long");
}

function nextByte(bytes, state) {
  if (state.pos >= bytes.length) throw new Error("truncated varint");
  return bytes[state.pos++];
}

/** An integer as JSON can hold it without loss. */
function numberValue(value) {
  return value <= Number.MAX_SAFE_INTEGER ? Number(value) : value.toString();
}

/** Readable text: valid UTF-8 without control characters other than whitespace. */
function readableText(bytes) {
  const text = toUtf8(bytes);
  if (text === null) return null;
  return /[\u0000-\u0008\u000e-\u001f\u007f]/.test(text) ? null : text;
}

/** Decodes a message; throws when the bytes are not a plausible message. */
function decodeMessage(bytes, path, depth, budget) {
  if (depth > MAX_DEPTH) throw new Error("too deep");
  const state = { pos: 0 };
  const fields = new Map();
  while (state.pos < bytes.length) {
    if (--budget.items < 0) throw new Error("too many fields");
    const key = Number(readVarint(bytes, state));
    const number = Math.floor(key / 8);
    const wire = key % 8;
    if (number < 1 || number > 536870911) throw new Error("bad field number");
    let value;
    if (wire === 0) {
      value = numberValue(readVarint(bytes, state));
    } else if (wire === 1 || wire === 5) {
      const size = wire === 1 ? 8 : 4;
      if (state.pos + size > bytes.length) throw new Error("truncated fixed");
      const view = new DataView(bytes.buffer, bytes.byteOffset + state.pos, size);
      value = wire === 1 ? numberValue(view.getBigUint64(0, true)) : view.getUint32(0, true);
      state.pos += size;
    } else if (wire === 2) {
      const length = Number(readVarint(bytes, state));
      if (state.pos + length > bytes.length) throw new Error("truncated bytes");
      const chunk = bytes.subarray(state.pos, state.pos + length);
      state.pos += length;
      value = decodeLengthDelimited(chunk, path ? path + "." + number : String(number), depth, budget);
    } else {
      throw new Error("unsupported wire type");
    }
    if (!fields.has(number)) fields.set(number, []);
    fields.get(number).push(value);
  }
  const message = {};
  for (const [number, values] of [...fields].sort((a, b) => a[0] - b[0])) {
    const fieldPath = path ? path + "." + number : String(number);
    const name = fieldNames[fieldPath] || String(number);
    message[name] = values.length === 1 ? values[0] : values;
  }
  return message;
}

/**
 * A length-delimited field is a string, a nested message or raw bytes. Readable text is taken
 * as a string, since short texts often happen to be messages: "hi" is field 13 with value 105.
 * The exception is a line feed at the start. It is also the key of a string in field 1, how
 * most messages begin, and in text the next character hardly ever is the matching length.
 */
function decodeLengthDelimited(chunk, path, depth, budget) {
  const text = readableText(chunk);
  if (text !== null && !text.startsWith("\n")) return text;
  try {
    return decodeMessage(chunk, path, depth + 1, budget);
  } catch (_) {
    return text ?? { base64: chunk.toBase64() };
  }
}

function decodeProtobuf(bytes) {
  return decodeMessage(bytes, "", 0, { items: itemsIn(bytes) });
}

/** gRPC and gRPC-Web frames: 1 flag byte, 4 length bytes, then a message or trailers. */
function decodeGrpc(bytes) {
  const messages = [];
  const trailers = {};
  let pos = 0;
  while (pos + 5 <= bytes.length) {
    const flag = bytes[pos];
    const length = ((bytes[pos + 1] << 24) >>> 0) + (bytes[pos + 2] << 16) + (bytes[pos + 3] << 8) + bytes[pos + 4];
    pos += 5;
    if (pos + length > bytes.length) throw new Error("truncated frame");
    let payload = bytes.subarray(pos, pos + length);
    pos += length;
    if (flag & 0x80) {
      for (const line of (toUtf8(payload) || "").split(/\r?\n/)) {
        const colon = line.indexOf(":");
        if (colon > 0) trailers[line.slice(0, colon).trim()] = line.slice(colon + 1).trim();
      }
      continue;
    }
    if (flag & 0x01) payload = fromBase64(mitmora.encoding.gzipDecompress(payload.toBase64()));
    messages.push(payload.length ? decodeProtobuf(payload) : {});
  }
  if (pos !== bytes.length) throw new Error("trailing bytes");
  const result = { messages };
  if (Object.keys(trailers).length) result.trailers = trailers;
  return result;
}

// ---------------------------------------------------------------------------------------------
// MessagePack

function decodeMsgpack(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const state = { pos: 0, items: itemsIn(bytes) };
  const need = (n) => {
    if (state.pos + n > bytes.length) throw new Error("truncated msgpack");
  };
  const str = (n) => {
    need(n);
    const text = toUtf8(bytes.subarray(state.pos, state.pos + n));
    state.pos += n;
    if (text === null) throw new Error("invalid utf-8");
    return text;
  };
  const bin = (n) => {
    need(n);
    const out = { base64: bytes.subarray(state.pos, state.pos + n).toBase64() };
    state.pos += n;
    return out;
  };
  const read = (depth) => {
    if (depth > MAX_DEPTH || --state.items < 0) throw new Error("too deep");
    need(1);
    const b = bytes[state.pos++];
    if (b < 0x80) return b;
    if (b >= 0xe0) return b - 0x100;
    if ((b & 0xf0) === 0x80) return map(b & 15, depth);
    if ((b & 0xf0) === 0x90) return array(b & 15, depth);
    if ((b & 0xe0) === 0xa0) return str(b & 31);
    const u = (n) => {
      need(n);
      const v = n === 1 ? view.getUint8(state.pos) : n === 2 ? view.getUint16(state.pos) : n === 4 ? view.getUint32(state.pos) : numberValue(view.getBigUint64(state.pos));
      state.pos += n;
      return v;
    };
    const s = (n) => {
      need(n);
      const v = n === 1 ? view.getInt8(state.pos) : n === 2 ? view.getInt16(state.pos) : n === 4 ? view.getInt32(state.pos) : view.getBigInt64(state.pos);
      state.pos += n;
      return typeof v === "bigint" ? (v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v.toString()) : v;
    };
    switch (b) {
      case 0xc0: return null;
      case 0xc2: return false;
      case 0xc3: return true;
      case 0xc4: return bin(u(1));
      case 0xc5: return bin(u(2));
      case 0xc6: return bin(u(4));
      case 0xc7: return ext(u(1));
      case 0xc8: return ext(u(2));
      case 0xc9: return ext(u(4));
      case 0xca: { need(4); const v = view.getFloat32(state.pos); state.pos += 4; return v; }
      case 0xcb: { need(8); const v = view.getFloat64(state.pos); state.pos += 8; return v; }
      case 0xcc: return u(1);
      case 0xcd: return u(2);
      case 0xce: return u(4);
      case 0xcf: return u(8);
      case 0xd0: return s(1);
      case 0xd1: return s(2);
      case 0xd2: return s(4);
      case 0xd3: return s(8);
      case 0xd4: return ext(1);
      case 0xd5: return ext(2);
      case 0xd6: return ext(4);
      case 0xd7: return ext(8);
      case 0xd8: return ext(16);
      case 0xd9: return str(u(1));
      case 0xda: return str(u(2));
      case 0xdb: return str(u(4));
      case 0xdc: return array(u(2), depth);
      case 0xdd: return array(u(4), depth);
      case 0xde: return map(u(2), depth);
      case 0xdf: return map(u(4), depth);
      default: throw new Error("reserved msgpack byte");
    }
  };
  const ext = (n) => {
    need(1 + n);
    const type = view.getInt8(state.pos);
    const data = bytes.subarray(state.pos + 1, state.pos + 1 + n);
    state.pos += 1 + n;
    if (type === -1 && (n === 4 || n === 8 || n === 12)) {
      const d = new DataView(data.buffer, data.byteOffset, n);
      const seconds = n === 4 ? d.getUint32(0) : n === 8 ? d.getUint32(4) + (d.getUint32(0) & 3) * 4294967296 : Number(d.getBigInt64(4));
      return { timestamp: new Date(seconds * 1000).toISOString() };
    }
    return { ext: type, base64: data.toBase64() };
  };
  const array = (n, depth) => {
    const out = [];
    for (let i = 0; i < n; i++) out.push(read(depth + 1));
    return out;
  };
  const map = (n, depth) => {
    const out = {};
    for (let i = 0; i < n; i++) {
      const key = read(depth + 1);
      out[typeof key === "string" ? key : JSON.stringify(key)] = read(depth + 1);
    }
    return out;
  };
  const value = read(0);
  if (state.pos !== bytes.length) throw new Error("trailing bytes");
  return value;
}

// ---------------------------------------------------------------------------------------------
// CBOR

const BREAK = Symbol("break");

function decodeCbor(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const state = { pos: 0, items: itemsIn(bytes) };
  const need = (n) => {
    if (state.pos + n > bytes.length) throw new Error("truncated cbor");
  };
  const length = (info) => {
    if (info < 24) return info;
    const size = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : info === 27 ? 8 : 0;
    if (!size) throw new Error("bad length");
    need(size);
    const v = size === 1 ? view.getUint8(state.pos) : size === 2 ? view.getUint16(state.pos) : size === 4 ? view.getUint32(state.pos) : numberValue(view.getBigUint64(state.pos));
    state.pos += size;
    return v;
  };
  const half = (h) => {
    const exp = (h >> 10) & 31, frac = h & 1023, sign = h & 0x8000 ? -1 : 1;
    if (exp === 0) return sign * Math.pow(2, -14) * (frac / 1024);
    if (exp === 31) return frac ? NaN : sign * Infinity;
    return sign * Math.pow(2, exp - 15) * (1 + frac / 1024);
  };
  const chunked = (major, depth) => {
    const parts = [];
    for (;;) {
      const part = read(depth + 1);
      if (part === BREAK) break;
      parts.push(part);
    }
    return major === 3 ? parts.join("") : { base64: fromBase64(parts.map((p) => p.base64).join("")).toBase64() };
  };
  const read = (depth) => {
    if (depth > MAX_DEPTH || --state.items < 0) throw new Error("too deep");
    need(1);
    const initial = bytes[state.pos++];
    const major = initial >> 5, info = initial & 31;
    if (major === 7) {
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22 || info === 23) return null;
      if (info === 25) { need(2); const v = half(view.getUint16(state.pos)); state.pos += 2; return v; }
      if (info === 26) { need(4); const v = view.getFloat32(state.pos); state.pos += 4; return v; }
      if (info === 27) { need(8); const v = view.getFloat64(state.pos); state.pos += 8; return v; }
      if (info === 31) return BREAK;
      return { simple: info < 24 ? info : length(info) };
    }
    if (info === 31 && (major === 2 || major === 3)) return chunked(major, depth);
    if (info === 31 && major === 4) {
      const out = [];
      for (let v = read(depth + 1); v !== BREAK; v = read(depth + 1)) out.push(v);
      return out;
    }
    if (info === 31 && major === 5) {
      const out = {};
      for (let k = read(depth + 1); k !== BREAK; k = read(depth + 1)) out[typeof k === "string" ? k : JSON.stringify(k)] = read(depth + 1);
      return out;
    }
    const n = length(info);
    switch (major) {
      case 0: return n;
      case 1: return typeof n === "number" ? -1 - n : "-" + (BigInt(n) + 1n).toString();
      case 2: { need(n); const v = { base64: bytes.subarray(state.pos, state.pos + n).toBase64() }; state.pos += n; return v; }
      case 3: {
        need(n);
        const text = toUtf8(bytes.subarray(state.pos, state.pos + n));
        state.pos += n;
        if (text === null) throw new Error("invalid utf-8");
        return text;
      }
      case 4: { const out = []; for (let i = 0; i < n; i++) out.push(read(depth + 1)); return out; }
      case 5: {
        const out = {};
        for (let i = 0; i < n; i++) {
          const key = read(depth + 1);
          out[typeof key === "string" ? key : JSON.stringify(key)] = read(depth + 1);
        }
        return out;
      }
      case 6: {
        const value = read(depth + 1);
        if (n === 0 && typeof value === "string") return { datetime: value };
        if (n === 1 && typeof value === "number") return { datetime: new Date(value * 1000).toISOString() };
        return { tag: n, value };
      }
      default: throw new Error("bad major type");
    }
  };
  const value = read(0);
  if (value === BREAK || state.pos !== bytes.length) throw new Error("trailing bytes");
  return value;
}

// ---------------------------------------------------------------------------------------------
// Extensions

function codec(decode) {
  return (input) => {
    if (!input || input.size > MAX_INPUT) return null;
    try {
      const bytes = inputBytes(input);
      if (!bytes.length) return null;
      return JSON.stringify(decode(bytes, input), null, 2);
    } catch (_) {
      return null;
    }
  };
}

mitmora.onBodyCodec("protobuf", codec((bytes, input) => {
  const type = String(input.contentType || "").toLowerCase();
  if (type.startsWith("application/grpc-web-text")) {
    const text = toUtf8(bytes);
    if (text === null) throw new Error("grpc-web-text is base64");
    return decodeGrpc(fromBase64(text));
  }
  return type.startsWith("application/grpc") ? decodeGrpc(bytes) : decodeProtobuf(bytes);
}));
mitmora.onBodyCodec("msgpack", codec(decodeMsgpack));
mitmora.onBodyCodec("cbor", codec(decodeCbor));

mitmora.onUiRender("names", (context) => {
  const t = strings(context.locale);
  const text = Object.entries(fieldNames).map(([path, name]) => path + " = " + name).join("\n");
  return {
    type: "column",
    children: [
      { type: "text", tone: "muted", text: t.intro },
      { type: "code", content: EXAMPLE },
      {
        type: "form", id: "names", action: "saveNames", label: t.save,
        fields: [{ id: "names", type: "textarea", label: t.names, value: text, rows: 12 }],
      },
    ],
  };
});

mitmora.onAction("saveNames", (context) => {
  const t = strings(context.locale);
  const parsed = parseNames((context.values || {}).names);
  if (parsed.error !== undefined) return { notify: t.invalid(parsed.error) };
  mitmora.storage.set("names", parsed.names);
  fieldNames = parsed.names;
  return { notify: t.saved(Object.keys(parsed.names).length) };
});
