// OpenAPI & Type Generator: infers an API description from captured HTTP flows.
//
// Paths are templated from identifier-like segments (`/users/42` → `/users/{userId}`), and
// JSON bodies, query strings and form bodies are merged into schemas across all samples.
// No example values are written. Path segments and field names that look like data (numbers,
// dates, email addresses, tokens) become parameters and maps; other names appear as captured.

const MAX_FLOWS = 1000;
const MAX_JSON = 1024 * 1024;
const MAX_DEPTH = 16;
const MAX_ARRAY_SAMPLES = 100;

// ---------------------------------------------------------------------------------------------
// Paths

function parseUrl(url) {
  const match = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(?:\?([^#]*))?/i.exec(String(url));
  if (!match) return null;
  return {
    origin: match[1].toLowerCase() + "://" + match[2].replace(/^.*@/, "").toLowerCase(),
    segments: match[3].split("/").filter((s) => s !== "").map(decodeSegment),
    query: match[4] === undefined ? "" : match[4],
  };
}

function decodeSegment(text) {
  try {
    return decodeURIComponent(text);
  } catch (_) {
    return text;
  }
}

/** Whether a name looks like data rather than a word a developer chose. */
function isData(name) {
  return /^\d+$/.test(name)
    || /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(name)
    || /^[0-9a-f]{16,}$/i.test(name)
    || /^\d{4}-\d{2}-\d{2}/.test(name)
    || name.includes("@")
    // Letters and digits in turns, like `tok9f3a` but unlike `address1Line2`.
    || (name.match(/[A-Za-z]+|\d+/g) || []).length >= 5;
}

/** Whether a path segment looks like an identifier rather than a fixed name. */
function isIdentifier(segment) {
  return isData(segment)
    || (/^[A-Za-z0-9_-]{16,}$/.test(segment) && /\d/.test(segment) && /[A-Za-z]/.test(segment));
}

function singular(word) {
  const clean = word.replace(/[^A-Za-z0-9]+(.)?/g, (_, c) => (c ? c.toUpperCase() : ""));
  if (/ies$/i.test(clean) && clean.length > 4) return clean.slice(0, -3) + "y";
  if (/(ses|xes)$/i.test(clean)) return clean.slice(0, -2);
  if (/s$/i.test(clean) && !/ss$/i.test(clean) && clean.length > 3) return clean.slice(0, -1);
  return clean;
}

/** `{ template, params }` for a path, with parameters named after the segment before them. */
function templateOf(segments) {
  const params = [];
  const used = new Set();
  const parts = segments.map((segment, index) => {
    if (!isIdentifier(segment)) return segment.replace(/[{}]/g, "");
    const previous = index > 0 && !isIdentifier(segments[index - 1]) ? singular(segments[index - 1]) : "";
    let name = previous ? previous.charAt(0).toLowerCase() + previous.slice(1) + "Id" : "id";
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) name = "id";
    let unique = name;
    for (let n = 2; used.has(unique); n++) unique = name + n;
    used.add(unique);
    params.push({ name: unique, value: segment });
    return "{" + unique + "}";
  });
  return { template: "/" + parts.join("/"), params };
}

// ---------------------------------------------------------------------------------------------
// Schema inference: values are added to a node, which becomes a JSON Schema at the end.

function node() {
  return { types: new Set(), formats: new Set(), props: new Map(), keyCounts: new Map(), objects: 0, items: null, values: null };
}

/** The node of a field. Fields named after data are the values of a map and share one node. */
function fieldOf(target, name) {
  if (isData(name)) {
    if (!target.values) target.values = node();
    return target.values;
  }
  if (!target.props.has(name)) target.props.set(name, node());
  target.keyCounts.set(name, (target.keyCounts.get(name) || 0) + 1);
  return target.props.get(name);
}

function stringFormat(value) {
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$/.test(value)) return "date-time";
  if (/^\d{4}-\d{2}-\d{2}$/.test(value)) return "date";
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)) return "uuid";
  if (/^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$/.test(value)) return "email";
  if (/^https?:\/\/\S+$/.test(value)) return "uri";
  return "";
}

function add(target, value, depth) {
  if (depth > MAX_DEPTH) return;
  if (value === null || value === undefined) {
    target.types.add("null");
  } else if (Array.isArray(value)) {
    target.types.add("array");
    if (!target.items) target.items = node();
    for (const item of value.slice(0, MAX_ARRAY_SAMPLES)) add(target.items, item, depth + 1);
  } else if (typeof value === "object") {
    target.types.add("object");
    target.objects += 1;
    for (const [key, child] of Object.entries(value)) add(fieldOf(target, key), child, depth + 1);
  } else if (typeof value === "boolean") {
    target.types.add("boolean");
  } else if (typeof value === "number") {
    target.types.add(Number.isInteger(value) ? "integer" : "number");
  } else {
    target.types.add("string");
    target.formats.add(stringFormat(String(value)));
  }
}

/** A query or form value, typed when it reads as a number or boolean. */
function addScalar(target, text) {
  if (/^-?\d{1,15}$/.test(text)) add(target, Number(text), 0);
  else if (/^-?\d+\.\d+$/.test(text)) add(target, Number(text), 0);
  else if (text === "true" || text === "false") add(target, text === "true", 0);
  else add(target, text, 0);
}

function schemaOf(target) {
  const types = new Set(target.types);
  if (types.has("integer") && types.has("number")) types.delete("integer");
  const nullable = types.delete("null");
  const list = [...types];
  if (!list.length) return nullable ? { type: "null" } : {};
  const schema = { type: list.length === 1 && !nullable ? list[0] : nullable ? [...list, "null"] : list };
  if (types.has("string") && target.formats.size === 1) {
    const [format] = target.formats;
    if (format) schema.format = format;
  }
  if (types.has("object")) {
    const properties = {};
    for (const [key, child] of target.props) properties[key] = schemaOf(child);
    if (target.props.size || !target.values) schema.properties = properties;
    if (target.values) schema.additionalProperties = schemaOf(target.values);
    const required = [...target.keyCounts].filter(([, count]) => count === target.objects).map(([key]) => key);
    if (required.length) schema.required = required;
  }
  if (types.has("array") && target.items) schema.items = schemaOf(target.items);
  return schema;
}

// ---------------------------------------------------------------------------------------------
// Collecting operations

function header(headers, name) {
  const wanted = name.toLowerCase();
  for (const [key, value] of headers || []) if (key.toLowerCase() === wanted) return value;
  return null;
}

function mediaType(headers) {
  const value = header(headers, "content-type");
  return value ? value.split(";")[0].trim().toLowerCase() : "";
}

function isJson(type) {
  return type === "application/json" || /\+json$/.test(type) || type === "text/json";
}

function formPairs(text) {
  return String(text).split("&").filter(Boolean).map((part) => {
    const eq = part.indexOf("=");
    const key = eq < 0 ? part : part.slice(0, eq);
    const value = eq < 0 ? "" : part.slice(eq + 1);
    return [decodeSegment(key.replace(/\+/g, " ")), decodeSegment(value.replace(/\+/g, " "))];
  });
}

/** Adds a message body to `content` (media type → node); returns whether it had one. */
function addBody(content, message) {
  if (!message) return false;
  const type = mediaType(message.headers);
  const text = typeof message.bodyText === "string" ? message.bodyText : null;
  const hasBody = Boolean(text) || Boolean(message.bodyBase64) || Number(message.bodySize) > 0;
  if (!hasBody) return false;
  const key = type || "application/octet-stream";
  if (!content.has(key)) content.set(key, { node: node(), kind: "binary" });
  const entry = content.get(key);
  if (isJson(type) && text && text.length <= MAX_JSON) {
    try {
      add(entry.node, JSON.parse(text), 0);
      entry.kind = "json";
      return true;
    } catch (_) {
      // Invalid JSON is described as text.
    }
  }
  if (type === "application/x-www-form-urlencoded" && text !== null) {
    const values = {};
    for (const [key, value] of formPairs(text)) values[key] = value;
    entry.node.types.add("object");
    entry.node.objects += 1;
    for (const [key, value] of Object.entries(values)) addScalar(fieldOf(entry.node, key), value);
    entry.kind = "json";
    return true;
  }
  if (entry.kind !== "json") entry.kind = text !== null && !/^multipart\//.test(type) ? "text" : "binary";
  return true;
}

/** The inferred model of a set of flows. */
function collect(flows) {
  const origins = new Set();
  const operations = new Map();
  let used = 0;
  for (const flow of flows) {
    const request = flow && flow.request;
    if (!request) continue;
    const url = parseUrl(request.url);
    if (!url) continue;
    used += 1;
    origins.add(url.origin);
    const method = String(request.method || "GET").toLowerCase();
    const { template, params } = templateOf(url.segments);
    const key = method + " " + template;
    if (!operations.has(key)) {
      operations.set(key, {
        method, template, origins: new Set(), pathParams: params.map((p) => p.name),
        pathValues: new Map(), samples: 0, query: new Map(), requestContent: new Map(),
        requestBodies: 0, responses: new Map(),
      });
    }
    const op = operations.get(key);
    op.samples += 1;
    op.origins.add(url.origin);
    for (const param of params) {
      if (!op.pathValues.has(param.name)) op.pathValues.set(param.name, node());
      addScalar(op.pathValues.get(param.name), param.value);
    }
    const seen = new Set();
    for (const [name, value] of formPairs(url.query)) {
      if (!name || seen.has(name) || isData(name)) continue;
      seen.add(name);
      if (!op.query.has(name)) op.query.set(name, { node: node(), count: 0 });
      const entry = op.query.get(name);
      entry.count += 1;
      addScalar(entry.node, value);
    }
    if (addBody(op.requestContent, request)) op.requestBodies += 1;
    const response = flow.response;
    if (response && response.statusCode) {
      const status = String(response.statusCode);
      if (!op.responses.has(status)) op.responses.set(status, { reason: response.reason || "", content: new Map() });
      addBody(op.responses.get(status).content, response);
    }
  }
  return { origins, operations, used };
}

function pascal(text) {
  return String(text).split(/[^A-Za-z0-9]+/).filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1)).join("");
}

function operationIds(model) {
  const ids = new Map();
  const taken = new Set();
  for (const [key, op] of model.operations) {
    const words = op.template.split("/").filter(Boolean)
      .map((part) => (part.startsWith("{") ? "By" + pascal(part.slice(1, -1)) : pascal(part)));
    let id = op.method + (words.join("") || "Root");
    let unique = id;
    for (let n = 2; taken.has(unique); n++) unique = id + n;
    taken.add(unique);
    ids.set(key, unique);
  }
  return ids;
}

function contentSchemas(content) {
  const result = {};
  for (const [type, entry] of content) {
    if (entry.kind === "json") result[type] = { schema: schemaOf(entry.node) };
    else if (entry.kind === "text") result[type] = { schema: { type: "string" } };
    else result[type] = { schema: { type: "string", contentEncoding: "binary" } };
  }
  return result;
}

function openapiDocument(model) {
  const ids = operationIds(model);
  const origins = [...model.origins].sort();
  const paths = {};
  for (const [key, op] of model.operations) {
    const item = paths[op.template] || (paths[op.template] = {});
    if (op.pathParams.length && !item.parameters) {
      item.parameters = op.pathParams.map((name) => ({
        name, in: "path", required: true, schema: schemaOf(op.pathValues.get(name)),
      }));
    }
    if (origins.length > 1) {
      const servers = new Set((item.servers || []).map((server) => server.url));
      for (const origin of op.origins) servers.add(origin);
      item.servers = [...servers].sort().map((url) => ({ url }));
    }
    const operation = {
      operationId: ids.get(key),
      summary: op.method.toUpperCase() + " " + op.template,
      description: "Inferred from " + op.samples + " captured request" + (op.samples === 1 ? "" : "s") + ".",
    };
    if (op.query.size) {
      operation.parameters = [...op.query].map(([name, entry]) => ({
        name, in: "query", required: entry.count === op.samples, schema: schemaOf(entry.node),
      }));
    }
    if (op.requestContent.size) {
      operation.requestBody = {
        required: op.requestBodies === op.samples,
        content: contentSchemas(op.requestContent),
      };
    }
    const responses = {};
    for (const status of [...op.responses.keys()].sort()) {
      const response = op.responses.get(status);
      const value = { description: response.reason || "HTTP " + status };
      if (response.content.size) value.content = contentSchemas(response.content);
      responses[status] = value;
    }
    operation.responses = Object.keys(responses).length ? responses : { default: { description: "No response captured" } };
    item[op.method] = operation;
  }
  const document = {
    openapi: "3.1.0",
    info: {
      title: "Inferred API",
      version: "0.0.0",
      description: "Inferred by Mitmora from " + model.used + " captured HTTP request" + (model.used === 1 ? "" : "s")
        + ". Types and required fields reflect only the traffic seen; review before use.",
    },
    paths,
  };
  if (origins.length) document.servers = origins.map((url) => ({ url }));
  return document;
}

// ---------------------------------------------------------------------------------------------
// TypeScript and JSON Schema

function propertyName(name) {
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name) ? name : JSON.stringify(name);
}

function tsType(schema, indent) {
  const types = Array.isArray(schema.type) ? schema.type : schema.type ? [schema.type] : [];
  if (!types.length) return "unknown";
  const parts = types.map((type) => {
    if (type === "integer" || type === "number") return "number";
    if (type === "string" || type === "boolean" || type === "null") return type;
    if (type === "array") {
      const inner = schema.items ? tsType(schema.items, indent) : "unknown";
      return (/[|&]/.test(inner) && !inner.startsWith("{") ? "(" + inner + ")" : inner) + "[]";
    }
    if (type === "object") {
      const entries = Object.entries(schema.properties || {});
      const values = schema.additionalProperties;
      if (!entries.length) return "Record<string, " + (values ? tsType(values, indent) : "unknown") + ">";
      const required = new Set(schema.required || []);
      const pad = "  ".repeat(indent + 1);
      const lines = entries.map(([name, child]) =>
        pad + propertyName(name) + (required.has(name) ? "" : "?") + ": " + tsType(child, indent + 1) + ";");
      // An index signature has to cover the named fields as well.
      if (values) lines.push(pad + "[key: string]: unknown;");
      return "{\n" + lines.join("\n") + "\n" + "  ".repeat(indent) + "}";
    }
    return "unknown";
  });
  return [...new Set(parts)].join(" | ");
}

/** Named schemas of every operation: query, request body and JSON responses. */
function namedSchemas(model) {
  const document = openapiDocument(model);
  const named = [];
  for (const item of Object.values(document.paths)) {
    for (const [method, operation] of Object.entries(item)) {
      if (method === "parameters" || method === "servers") continue;
      const base = pascal(operation.operationId);
      const params = operation.parameters || [];
      if (params.length) {
        const properties = {};
        const required = [];
        for (const param of params) {
          properties[param.name] = param.schema;
          if (param.required) required.push(param.name);
        }
        named.push([base + "Query", { type: "object", properties, required }, operation.summary]);
      }
      const json = (content) => Object.entries(content || {}).find(([, value]) => value.schema && value.schema.type);
      const request = operation.requestBody && json(operation.requestBody.content);
      if (request) named.push([base + "Request", request[1].schema, operation.summary]);
      for (const [status, response] of Object.entries(operation.responses)) {
        const body = json(response.content);
        if (body && body[1].schema.type !== "string") {
          named.push([base + "Response" + status, body[1].schema, operation.summary + " → " + status]);
        }
      }
    }
  }
  return { document, named };
}

function typescript(model) {
  const { named } = namedSchemas(model);
  const blocks = ["// Inferred by Mitmora from " + model.used + " captured requests; review before use."];
  for (const [name, schema, summary] of named) {
    const type = tsType(schema, 0);
    const doc = "/** " + summary.replace(/\*\//g, "* /") + " */";
    blocks.push(type.startsWith("{") ? doc + "\nexport interface " + name + " " + type : doc + "\nexport type " + name + " = " + type + ";");
  }
  return blocks.join("\n\n") + "\n";
}

function jsonSchema(model) {
  const { named } = namedSchemas(model);
  const defs = {};
  for (const [name, schema, summary] of named) defs[name] = Object.assign({ description: summary }, schema);
  return {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    description: "Inferred by Mitmora from " + model.used + " captured requests.",
    $defs: defs,
  };
}

// ---------------------------------------------------------------------------------------------
// Extensions

function flowsByIds(ids) {
  const flows = [];
  for (const id of ids.slice(0, MAX_FLOWS)) {
    const flow = mitmora.flows.get(id, { body: "all" });
    if (flow && flow.type === "http") flows.push(flow);
  }
  return flows;
}

mitmora.onExporter("openapi", ({ flowIds }) => ({
  text: JSON.stringify(openapiDocument(collect(flowsByIds(flowIds))), null, 2),
  filename: "openapi.json",
  mimeType: "application/json",
}));

mitmora.onExporter("typescript", ({ flowIds }) => ({
  text: typescript(collect(flowsByIds(flowIds))),
  filename: "api-types.ts",
  mimeType: "text/plain",
}));

mitmora.onExporter("jsonschema", ({ flowIds }) => ({
  text: JSON.stringify(jsonSchema(collect(flowsByIds(flowIds))), null, 2),
  filename: "api-schemas.json",
  mimeType: "application/json",
}));

mitmora.onMcpTool("inferOpenapi", (args) => {
  const limit = Math.max(1, Math.min(MAX_FLOWS, Number(args.limit) || 500));
  const filter = typeof args.filter === "string" && args.filter.trim() ? args.filter.trim() : null;
  const ids = mitmora.flows.list(filter, limit).filter((flow) => flow.type === "http").map((flow) => flow.id);
  return openapiDocument(collect(flowsByIds(ids)));
});
