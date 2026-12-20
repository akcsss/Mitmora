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
const MAX_INPUT = 1024 * 1024;
const MAX_DEPTH = 32;
const MAX_ITEMS = 10000;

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

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_INDEX = (() => {
  const index = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64.length; i++) index[B64.charCodeAt(i)] = i;
  index["-".charCodeAt(0)] = 62;
  index["_".charCodeAt(0)] = 63;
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

function fromUtf8(text) {
  const out = [];
  for (const ch of String(text)) {
    let code = ch.codePointAt(0);
    if (code < 0x80) out.push(code);
    else if (code < 0x800) out.push(0xc0 | (code >> 6), 0x80 | (code & 63));
    else if (code < 0x10000) out.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 63), 0x80 | (code & 63));
    else out.push(0xf0 | (code >> 18), 0x80 | ((code >> 12) & 63), 0x80 | ((code >> 6) & 63), 0x80 | (code & 63));
  }
  return Uint8Array.from(out);
}

/** Strict UTF-8 decoding; returns null for invalid sequences. */
function toUtf8(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length;) {
    const b = bytes[i];
    let code, extra;
    if (b < 0x80) { code = b; extra = 0; }
    else if (b >= 0xc2 && b < 0xe0) { code = b & 31; extra = 1; }
    else if (b >= 0xe0 && b < 0xf0) { code = b & 15; extra = 2; }
    else if (b >= 0xf0 && b < 0xf5) { code = b & 7; extra = 3; }
    else return null;
    for (let k = 1; k <= extra; k++) {
      const c = bytes[i + k];
      if (c === undefined || (c & 0xc0) !== 0x80) return null;
      code = (code << 6) | (c & 63);
    }
    if ((extra === 2 && (code < 0x800 || (code >= 0xd800 && code < 0xe000))) || (extra === 3 && (code < 0x10000 || code > 0x10ffff))) return null;
    out += String.fromCodePoint(code);
    i += extra + 1;
  }
  return out;
}

function inputBytes(input) {
  if (input.bodyBase64) return fromBase64(input.bodyBase64);
  if (typeof input.bodyText === "string") return fromUtf8(input.bodyText);
  return new Uint8Array(0);
}

// ---------------------------------------------------------------------------------------------
// Protobuf (schemaless)

function readVarint(bytes, state) {
  let result = 0n;
  let shift = 0n;
  for (let i = 0; i < 10; i++) {
    if (state.pos >= bytes.length) throw new Error("truncated varint");
    const b = bytes[state.pos++];
    result |= BigInt(b & 0x7f) << shift;
    if (!(b & 0x80)) return result;
    shift += 7n;
  }
  throw new Error("varint too long");
}

function numberValue(big) {
  return big <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(big) : big.toString();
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
    const key = readVarint(bytes, state);
    const number = Number(key >> 3n);
    const wire = Number(key & 7n);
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
 * A length-delimited field is a string, a nested message or raw bytes. Nested messages almost
 * always contain control bytes (keys and lengths), so readable text is taken as a string.
 */
function decodeLengthDelimited(chunk, path, depth, budget) {
  if (!chunk.length) return "";
  const text = readableText(chunk);
  if (text !== null) return text;
  try {
    return decodeMessage(chunk, path, depth + 1, budget);
  } catch (_) {
    return { base64: toBase64(chunk) };
  }
}

function decodeProtobuf(bytes) {
  return decodeMessage(bytes, "", 0, { items: MAX_ITEMS });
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
    if (flag & 0x01) payload = fromBase64(mitmora.encoding.gzipDecompress(toBase64(payload)));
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
  const state = { pos: 0, items: MAX_ITEMS };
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
    const out = { base64: toBase64(bytes.subarray(state.pos, state.pos + n)) };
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
    return { ext: type, base64: toBase64(data) };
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
  const state = { pos: 0, items: MAX_ITEMS };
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
    return major === 3 ? parts.join("") : { base64: parts.map((p) => p.base64).join("") };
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
      case 2: { need(n); const v = { base64: toBase64(bytes.subarray(state.pos, state.pos + n)) }; state.pos += n; return v; }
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
