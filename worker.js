const VERSION = "4.0.0";
const BUCKET_NAME = "api";
const COOKIE_NAME = "session";

const PUBLIC_UPLOAD_PATH = "/public/upload";
const PUBLIC_PREFIX = "/f/";
const PUBLIC_EXPIRY = "7d";
const PUBLIC_MAX_BYTES = 100 * 1024 * 1024;

/* Types that must never render inline from this origin. */
const UNSAFE_INLINE_TYPES = [
  "text/html",
  "application/xhtml+xml",
  "image/svg+xml",
  "text/xml",
  "application/xml",
  "text/javascript",
  "application/javascript",
  "application/x-javascript",
];

const EXPIRATIONS = {
  "1h": 60 * 60,
  "6h": 6 * 60 * 60,
  "12h": 12 * 60 * 60,
  "1d": 24 * 60 * 60,
  "3d": 3 * 24 * 60 * 60,
  "7d": 7 * 24 * 60 * 60,
  "30d": 30 * 24 * 60 * 60,
  "90d": 90 * 24 * 60 * 60,
  "never": null,
};

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, HEAD, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type, Range",
  "Access-Control-Expose-Headers":
    "Content-Length, Content-Range, Content-Type, ETag, Accept-Ranges",
};

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "SAMEORIGIN",
  "Referrer-Policy": "same-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
};

/* ============================================================
   MAIN
   ============================================================ */

export default {
  async fetch(request, env, ctx) {
    try {
      const url = new URL(request.url);

      if (request.method === "OPTIONS") {
        return new Response(null, {
          status: 204,
          headers: { ...CORS_HEADERS, ...SECURITY_HEADERS },
        });
      }

      if (request.method === "GET" && url.pathname === "/") {
        return publicPage();
      }

      if (request.method === "GET" && url.pathname === "/docs") {
        return docsPage();
      }

      if (
        url.pathname === PUBLIC_UPLOAD_PATH &&
        (request.method === "PUT" || request.method === "POST")
      ) {
        return await publicUpload(request, env, url);
      }

      if (
        url.pathname.startsWith(PUBLIC_PREFIX) &&
        (request.method === "GET" || request.method === "HEAD")
      ) {
        const id = decodeURIComponent(url.pathname.slice(PUBLIC_PREFIX.length));

        const wantsBytes =
          url.searchParams.has("raw") || url.searchParams.has("download");

        const wantsPage =
          request.method === "GET" &&
          !wantsBytes &&
          (request.headers.get("Accept") || "").includes("text/html");

        return wantsPage
          ? await publicPreview(request, env, id, url)
          : await publicDownload(request, env, id);
      }

      if (request.method === "POST" && url.pathname === "/auth/login") {
        return await login(request, env);
      }

      if (request.method === "POST" && url.pathname === "/auth/logout") {
        return logout();
      }

      if (request.method === "GET" && url.pathname === "/dashboard") {
        if (!isAuthenticated(request, env)) {
          return Response.redirect(`${url.origin}/`, 302);
        }
        return dashboardPage();
      }

      if (url.pathname.startsWith("/api/")) {
        if (!isAuthenticated(request, env)) {
          return json(
            {
              error: {
                message: "Unauthorized",
                type: "authentication_error",
              },
            },
            401,
            { "WWW-Authenticate": 'Bearer realm="Content Delivery"' }
          );
        }
        return await handleAPI(request, env, ctx, url);
      }

      if (request.method === "GET") {
        return notFoundPage();
      }

      return json({ error: { message: "Not found" } }, 404);
    } catch (error) {
      console.error("Worker error:", error);
      return json({ error: { message: "Internal server error" } }, 500);
    }
  },

  async scheduled(controller, env, ctx) {
    ctx.waitUntil(cleanupExpiredFiles(env));
  },
};

/* ============================================================
   AUTHENTICATION
   ============================================================ */

function getApiKey(env) {
  return String(env.API_KEY || "");
}

function isAuthenticated(request, env) {
  const apiKey = getApiKey(env);

  if (!apiKey) {
    console.error("API_KEY is not configured.");
    return false;
  }

  const authorization = request.headers.get("Authorization");

  if (authorization) {
    const match = authorization.match(/^Bearer\s+(.+)$/i);
    if (match && safeEqual(match[1], apiKey)) {
      return true;
    }
  }

  const cookies = parseCookies(request.headers.get("Cookie") || "");

  if (cookies[COOKIE_NAME] && safeEqual(cookies[COOKIE_NAME], apiKey)) {
    return true;
  }

  return false;
}

async function login(request, env) {
  const apiKey = getApiKey(env);

  if (!apiKey) {
    return json(
      { error: { message: "API_KEY is not configured in the Worker." } },
      500
    );
  }

  let token = "";
  const contentType = request.headers.get("Content-Type") || "";

  if (contentType.toLowerCase().includes("application/json")) {
    try {
      const body = await request.json();
      token = String(body.token || "").trim();
    } catch {
      return json({ error: { message: "Invalid JSON." } }, 400);
    }
  } else {
    token = (await request.text()).trim();
  }

  if (!token || !safeEqual(token, apiKey)) {
    return json({ error: { message: "Invalid API key." } }, 401);
  }

  const cookie = [
    `${COOKIE_NAME}=${encodeURIComponent(apiKey)}`,
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Strict",
    "Max-Age=604800",
  ].join("; ");

  return new Response(
    JSON.stringify({ authenticated: true, redirect: "/dashboard" }),
    {
      status: 200,
      headers: {
        ...CORS_HEADERS,
        ...SECURITY_HEADERS,
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "Set-Cookie": cookie,
      },
    }
  );
}

function logout() {
  const cookie = [
    `${COOKIE_NAME}=`,
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Strict",
    "Max-Age=0",
  ].join("; ");

  return new Response(JSON.stringify({ authenticated: false }), {
    status: 200,
    headers: {
      ...CORS_HEADERS,
      ...SECURITY_HEADERS,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Set-Cookie": cookie,
    },
  });
}

function parseCookies(header) {
  const cookies = {};

  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index === -1) continue;

    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();

    try {
      cookies[key] = decodeURIComponent(value);
    } catch {
      cookies[key] = value;
    }
  }

  return cookies;
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length) return false;

  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return result === 0;
}

/* ============================================================
   API ROUTER
   ============================================================ */

async function handleAPI(request, env, ctx, url) {
  const path = url.pathname;

  if (path === "/api/health" && request.method === "GET") {
    return json({
      object: "health",
      status: "ok",
      service: "Content Delivery",
      version: VERSION,
      bucket: BUCKET_NAME,
      timestamp: new Date().toISOString(),
    });
  }

  if (path === "/api/stats" && request.method === "GET") {
    return await getStats(env);
  }

  if (path === "/api/files" && request.method === "GET") {
    return await listFiles(env, url);
  }

  if (path === "/api/upload" && request.method === "PUT") {
    return await uploadRaw(request, env, url);
  }

  if (path === "/api/upload" && request.method === "POST") {
    return await uploadMultipart(request, env, url);
  }

  if (path === "/api/files" && request.method === "DELETE") {
    return await bulkDelete(request, env);
  }

  if (path.startsWith("/api/files/")) {
    const id = decodeURIComponent(path.slice("/api/files/".length));

    if (!id || id.includes("/") || id.includes("\\")) {
      return json({ error: { message: "Invalid file ID." } }, 400);
    }

    if (request.method === "GET") return await downloadFile(request, env, id);
    if (request.method === "HEAD") return await headFile(env, id);
    if (request.method === "DELETE") return await deleteFile(env, id);
  }

  return json({ error: { message: "API endpoint not found." } }, 404);
}

/* ============================================================
   RAW UPLOAD
   ============================================================ */

async function uploadRaw(request, env, url) {
  if (!request.body) {
    return json({ error: { message: "Request body is empty." } }, 400);
  }

  const filename = sanitizeFilename(
    url.searchParams.get("filename") ||
      request.headers.get("X-Filename") ||
      "file"
  );

  const expiry = url.searchParams.get("expires") || "7d";

  if (!Object.prototype.hasOwnProperty.call(EXPIRATIONS, expiry)) {
    return json(
      {
        error: {
          message: "Invalid expiration.",
          allowed: Object.keys(EXPIRATIONS),
        },
      },
      400
    );
  }

  const expirySeconds = EXPIRATIONS[expiry];
  const id = generateId();
  const key = `files/${id}`;
  const uploadedAt = Date.now();
  const expiresAt =
    expirySeconds === null ? null : uploadedAt + expirySeconds * 1000;

  const contentType =
    request.headers.get("Content-Type") || "application/octet-stream";
  const contentLength = request.headers.get("Content-Length");

  const metadata = {
    originalName: filename,
    contentType: contentType,
    size: contentLength || "0",
    uploadedAt: String(uploadedAt),
    expiresAt: expiresAt === null ? "never" : String(expiresAt),
    visibility: "private",
  };

  /* Streams directly into R2 — no buffering, no size cap. */

  await env.BUCKET.put(key, request.body, {
    httpMetadata: {
      contentType,
      contentDisposition: buildContentDisposition(filename),
      cacheControl: "private, max-age=3600",
    },
    customMetadata: metadata,
  });

  return json(
    {
      object: "file",
      status: "complete",
      id,
      key,
      name: filename,
      size: contentLength ? Number(contentLength) : null,
      content_type: contentType,
      uploaded_at: new Date(uploadedAt).toISOString(),
      expires_at: expiresAt === null ? null : new Date(expiresAt).toISOString(),
      download_url: `${url.origin}/api/files/${encodeURIComponent(id)}`,
    },
    201
  );
}

/* ============================================================
   MULTIPART
   ============================================================ */

async function uploadMultipart(request, env, url) {
  const contentType = request.headers.get("Content-Type") || "";

  if (!contentType.toLowerCase().includes("multipart/form-data")) {
    return json(
      { error: { message: "POST /api/upload requires multipart/form-data." } },
      400
    );
  }

  const form = await request.formData();
  const file = form.get("file");

  if (!(file instanceof File)) {
    return json({ error: { message: 'Missing "file" field.' } }, 400);
  }

  const expiry =
    url.searchParams.get("expires") || String(form.get("expires") || "7d");

  if (!Object.prototype.hasOwnProperty.call(EXPIRATIONS, expiry)) {
    return json(
      {
        error: {
          message: "Invalid expiration.",
          allowed: Object.keys(EXPIRATIONS),
        },
      },
      400
    );
  }

  const expirySeconds = EXPIRATIONS[expiry];
  const id = generateId();
  const key = `files/${id}`;
  const uploadedAt = Date.now();
  const expiresAt =
    expirySeconds === null ? null : uploadedAt + expirySeconds * 1000;

  const filename = sanitizeFilename(file.name || "file");
  const fileType = file.type || "application/octet-stream";

  await env.BUCKET.put(key, file.stream(), {
    httpMetadata: {
      contentType: fileType,
      contentDisposition: buildContentDisposition(filename),
      cacheControl: "private, max-age=3600",
    },
    customMetadata: {
      originalName: filename,
      contentType: fileType,
      size: String(file.size),
      uploadedAt: String(uploadedAt),
      expiresAt: expiresAt === null ? "never" : String(expiresAt),
      visibility: "private",
    },
  });

  return json(
    {
      object: "file",
      status: "complete",
      id,
      key,
      name: filename,
      size: file.size,
      content_type: fileType,
      uploaded_at: new Date(uploadedAt).toISOString(),
      expires_at: expiresAt === null ? null : new Date(expiresAt).toISOString(),
      download_url: `${url.origin}/api/files/${encodeURIComponent(id)}`,
    },
    201
  );
}

/* ============================================================
   PUBLIC UPLOAD
   ============================================================ */

function publicUploadsEnabled(env) {
  return String(env.PUBLIC_UPLOADS ?? "true").toLowerCase() !== "false";
}

function safeServeType(contentType) {
  const base = String(contentType || "")
    .split(";")[0]
    .trim()
    .toLowerCase();

  if (UNSAFE_INLINE_TYPES.includes(base)) return "application/octet-stream";
  return contentType || "application/octet-stream";
}

function mustDownload(contentType) {
  const base = String(contentType || "")
    .split(";")[0]
    .trim()
    .toLowerCase();

  return UNSAFE_INLINE_TYPES.includes(base);
}

async function publicUpload(request, env, url) {
  if (!publicUploadsEnabled(env)) {
    return json({ error: { message: "Public uploads are turned off." } }, 403);
  }

  const declared = Number(request.headers.get("Content-Length") || "0");

  if (declared > PUBLIC_MAX_BYTES) {
    return json(
      {
        error: {
          message: `File is too large. The limit is ${formatBytes(
            PUBLIC_MAX_BYTES
          )}.`,
          max_bytes: PUBLIC_MAX_BYTES,
        },
      },
      413
    );
  }

  const requestType = request.headers.get("Content-Type") || "";

  let body;
  let filename;
  let declaredType;
  let size;

  if (requestType.toLowerCase().includes("multipart/form-data")) {
    const form = await request.formData();
    const file = form.get("file");

    if (!(file instanceof File)) {
      return json({ error: { message: 'Missing "file" field.' } }, 400);
    }

    if (file.size > PUBLIC_MAX_BYTES) {
      return json(
        {
          error: {
            message: `File is too large. The limit is ${formatBytes(
              PUBLIC_MAX_BYTES
            )}.`,
            max_bytes: PUBLIC_MAX_BYTES,
          },
        },
        413
      );
    }

    body = file.stream();
    filename = sanitizeFilename(file.name || "file");
    declaredType = file.type || "application/octet-stream";
    size = file.size;
  } else {
    if (!request.body) {
      return json({ error: { message: "Request body is empty." } }, 400);
    }

    /* R2 needs a known length for a streamed body, and without one the
       size cap is unenforceable. Reject chunked uploads here. */
    if (!declared) {
      return json({ error: { message: "Content-Length is required." } }, 411);
    }

    body = request.body;
    filename = sanitizeFilename(
      url.searchParams.get("filename") ||
        request.headers.get("X-Filename") ||
        "file"
    );
    declaredType = requestType || "application/octet-stream";
    size = declared;
  }

  const storedType = safeServeType(declaredType);
  const id = generateId();
  const key = `files/${id}`;
  const uploadedAt = Date.now();
  const expiresAt = uploadedAt + EXPIRATIONS[PUBLIC_EXPIRY] * 1000;

  await env.BUCKET.put(key, body, {
    httpMetadata: {
      contentType: storedType,
      contentDisposition: buildContentDisposition(
        filename,
        mustDownload(declaredType)
      ),
      cacheControl: "public, max-age=31536000, immutable",
    },
    customMetadata: {
      originalName: filename,
      contentType: storedType,
      size: String(size),
      uploadedAt: String(uploadedAt),
      expiresAt: String(expiresAt),
      visibility: "public",
      source: "public-upload",
    },
  });

  return json(
    {
      object: "file",
      status: "complete",
      id,
      name: filename,
      size,
      content_type: storedType,
      uploaded_at: new Date(uploadedAt).toISOString(),
      expires_at: new Date(expiresAt).toISOString(),
      url: `${url.origin}${PUBLIC_PREFIX}${encodeURIComponent(id)}`,
      download_url: `${url.origin}${PUBLIC_PREFIX}${encodeURIComponent(
        id
      )}?download=1`,
    },
    201
  );
}

/* ============================================================
   PUBLIC DOWNLOAD
   ============================================================ */

async function publicDownload(request, env, id) {
  const isHead = request.method === "HEAD";

  const missing = () =>
    isHead
      ? new Response(null, {
          status: 404,
          headers: { ...CORS_HEADERS, ...SECURITY_HEADERS },
        })
      : json({ error: { message: "File not found." } }, 404);

  if (!id || id.includes("/") || id.includes("\\")) return missing();

  const key = `files/${id}`;

  const object = isHead
    ? await env.BUCKET.head(key)
    : await env.BUCKET.get(key, { range: request.headers });

  /* Private files stay private, even if someone guesses this route. */
  if (!object || object.customMetadata?.visibility !== "public") {
    return missing();
  }

  if (isExpired(object)) {
    await env.BUCKET.delete(key);

    return isHead
      ? new Response(null, {
          status: 410,
          headers: { ...CORS_HEADERS, ...SECURITY_HEADERS },
        })
      : json({ error: { message: "This link has expired." } }, 410);
  }

  const headers = new Headers();
  object.writeHttpMetadata(headers);
  headers.set("ETag", object.httpEtag);
  headers.set("Accept-Ranges", "bytes");
  headers.set("Cache-Control", "public, max-age=31536000, immutable");

  const storedType = object.customMetadata?.contentType || "";
  const filename = sanitizeFilename(object.customMetadata?.originalName || id);
  const forced = mustDownload(storedType);
  const asked = new URL(request.url).searchParams.has("download");

  headers.set("Content-Type", safeServeType(storedType));
  headers.set(
    "Content-Disposition",
    buildContentDisposition(filename, forced || asked)
  );

  if (typeof object.size === "number") {
    headers.set("Content-Length", String(object.size));
  }

  let status = 200;

  if (!isHead && object.range && typeof object.range.offset === "number") {
    const start = object.range.offset;
    const end = start + object.range.length - 1;
    headers.set("Content-Range", `bytes ${start}-${end}/${object.size}`);
    status = 206;
  }

  return new Response(isHead ? null : object.body, {
    status,
    headers: {
      ...Object.fromEntries(headers.entries()),
      ...CORS_HEADERS,
      ...SECURITY_HEADERS,
    },
  });
}

/* ============================================================
   PUBLIC PREVIEW
   ============================================================ */

async function publicPreview(request, env, id, url) {
  if (!id || id.includes("/") || id.includes("\\")) return notFoundPage();

  const key = `files/${id}`;
  const object = await env.BUCKET.head(key);

  if (!object || object.customMetadata?.visibility !== "public") {
    return notFoundPage();
  }

  if (isExpired(object)) {
    await env.BUCKET.delete(key);
    return expiredPage();
  }

  const metadata = object.customMetadata || {};
  const expiresAt = Number(metadata.expiresAt);

  return previewPage({
    id,
    name: metadata.originalName || id,
    type: metadata.contentType || "application/octet-stream",
    size: Number(object.size || metadata.size || 0),
    expiresAt: Number.isFinite(expiresAt) ? expiresAt : null,
  });
}

/* ============================================================
   LIST
   ============================================================ */

async function listFiles(env, url) {
  let limit = Number(url.searchParams.get("limit") || "100");

  if (!Number.isFinite(limit)) limit = 100;
  limit = Math.max(1, Math.min(1000, Math.floor(limit)));

  const cursor = url.searchParams.get("cursor") || undefined;
  const search = (url.searchParams.get("search") || "").trim().toLowerCase();
  const type = (url.searchParams.get("type") || "").trim().toLowerCase();
  const sort = url.searchParams.get("sort") || "uploaded";
  const order = url.searchParams.get("order") || "desc";

  const result = await env.BUCKET.list({
    prefix: "files/",
    limit,
    cursor,
    include: ["customMetadata", "httpMetadata"],
  });

  let files = [];

  for (const object of result.objects) {
    const metadata = object.customMetadata || {};
    const id = object.key.slice("files/".length);

    const expiresAt =
      metadata.expiresAt === "never" ? null : Number(metadata.expiresAt || 0);

    if (expiresAt && expiresAt <= Date.now()) continue;

    const name = metadata.originalName || id;
    const mime =
      metadata.contentType ||
      object.httpMetadata?.contentType ||
      "application/octet-stream";

    if (search && !name.toLowerCase().includes(search)) continue;
    if (type && !mime.toLowerCase().includes(type)) continue;

    const isPublic = metadata.visibility === "public";

    files.push({
      id,
      key: object.key,
      name,
      size: Number(object.size || metadata.size || 0),
      content_type: mime,
      uploaded_at: metadata.uploadedAt
        ? new Date(Number(metadata.uploadedAt)).toISOString()
        : object.uploaded.toISOString(),
      expires_at: expiresAt ? new Date(expiresAt).toISOString() : null,
      etag: object.httpEtag,
      visibility: isPublic ? "public" : "private",
      public_url: isPublic ? `/f/${encodeURIComponent(id)}` : null,
      download_url: `/api/files/${encodeURIComponent(id)}`,
    });
  }

  files.sort((a, b) => {
    let av;
    let bv;

    if (sort === "name") {
      av = a.name.toLowerCase();
      bv = b.name.toLowerCase();
    } else if (sort === "size") {
      av = a.size;
      bv = b.size;
    } else {
      av = Date.parse(a.uploaded_at);
      bv = Date.parse(b.uploaded_at);
    }

    if (av < bv) return order === "asc" ? -1 : 1;
    if (av > bv) return order === "asc" ? 1 : -1;
    return 0;
  });

  return json({
    object: "list",
    data: files,
    pagination: {
      cursor: result.truncated ? result.cursor : null,
      has_more: result.truncated,
    },
    count: files.length,
  });
}

/* ============================================================
   STATS
   ============================================================ */

async function getStats(env) {
  let cursor;
  let files = 0;
  let bytes = 0;
  let expired = 0;
  let publicFiles = 0;

  do {
    const result = await env.BUCKET.list({
      prefix: "files/",
      limit: 1000,
      cursor,
      include: ["customMetadata"],
    });

    for (const object of result.objects) {
      const metadata = object.customMetadata || {};
      const expiresAt = metadata.expiresAt;

      if (
        expiresAt &&
        expiresAt !== "never" &&
        Number(expiresAt) <= Date.now()
      ) {
        expired++;
        continue;
      }

      files++;
      if (metadata.visibility === "public") publicFiles++;
      bytes += Number(object.size || metadata.size || 0);
    }

    cursor = result.truncated ? result.cursor : undefined;
  } while (cursor);

  return json({
    object: "stats",
    files,
    public_files: publicFiles,
    bytes,
    formatted_bytes: formatBytes(bytes),
    expired,
    bucket: BUCKET_NAME,
    version: VERSION,
  });
}

/* ============================================================
   DOWNLOAD
   ============================================================ */

async function downloadFile(request, env, id) {
  const key = `files/${id}`;

  const object = await env.BUCKET.get(key, { range: request.headers });

  if (!object) {
    return json({ error: { message: "File not found." } }, 404);
  }

  if (isExpired(object)) {
    await env.BUCKET.delete(key);
    return json({ error: { message: "File expired." } }, 410);
  }

  const headers = new Headers();
  object.writeHttpMetadata(headers);
  headers.set("ETag", object.httpEtag);
  headers.set("Accept-Ranges", "bytes");
  headers.set("Cache-Control", "private, max-age=3600");

  const filename = sanitizeFilename(object.customMetadata?.originalName || id);
  const download = new URL(request.url).searchParams.has("download");

  headers.set("Content-Disposition", buildContentDisposition(filename, download));

  if (typeof object.size === "number") {
    headers.set("Content-Length", String(object.size));
  }

  if (object.range && typeof object.range.offset === "number") {
    const start = object.range.offset;
    const end = start + object.range.length - 1;
    headers.set("Content-Range", `bytes ${start}-${end}/${object.size}`);
  }

  const isRange = request.headers.has("Range");

  return new Response(object.body, {
    status: isRange ? 206 : 200,
    headers: {
      ...Object.fromEntries(headers.entries()),
      ...CORS_HEADERS,
      ...SECURITY_HEADERS,
    },
  });
}

/* ============================================================
   HEAD
   ============================================================ */

async function headFile(env, id) {
  const object = await env.BUCKET.head(`files/${id}`);

  if (!object) {
    return new Response(null, {
      status: 404,
      headers: { ...CORS_HEADERS, ...SECURITY_HEADERS },
    });
  }

  if (isExpired(object)) {
    await env.BUCKET.delete(`files/${id}`);
    return new Response(null, {
      status: 410,
      headers: { ...CORS_HEADERS, ...SECURITY_HEADERS },
    });
  }

  const headers = new Headers();
  object.writeHttpMetadata(headers);
  headers.set("Content-Length", String(object.size));
  headers.set("ETag", object.httpEtag);
  headers.set("Accept-Ranges", "bytes");

  return new Response(null, {
    status: 200,
    headers: {
      ...Object.fromEntries(headers.entries()),
      ...CORS_HEADERS,
      ...SECURITY_HEADERS,
    },
  });
}

/* ============================================================
   DELETE
   ============================================================ */

async function deleteFile(env, id) {
  const key = `files/${id}`;
  const object = await env.BUCKET.head(key);

  if (!object) {
    return json({ error: { message: "File not found." } }, 404);
  }

  await env.BUCKET.delete(key);

  return json({ object: "file", deleted: true, id });
}

/* ============================================================
   BULK DELETE
   ============================================================ */

async function bulkDelete(request, env) {
  let body;

  try {
    body = await request.json();
  } catch {
    return json({ error: { message: "Expected JSON body." } }, 400);
  }

  if (!Array.isArray(body.ids)) {
    return json({ error: { message: "ids must be an array." } }, 400);
  }

  if (body.ids.length === 0) {
    return json({ error: { message: "No IDs supplied." } }, 400);
  }

  if (body.ids.length > 1000) {
    return json({ error: { message: "Maximum 1000 IDs per request." } }, 400);
  }

  const keys = body.ids
    .map((id) => String(id))
    .filter((id) => id && !id.includes("/") && !id.includes("\\"))
    .map((id) => `files/${id}`);

  await env.BUCKET.delete(keys);

  return json({ object: "bulk_delete", deleted: keys.length });
}

/* ============================================================
   EXPIRATION CLEANUP
   ============================================================ */

function isExpired(object) {
  const expiresAt = object.customMetadata?.expiresAt;

  if (!expiresAt || expiresAt === "never") return false;

  const timestamp = Number(expiresAt);
  return Number.isFinite(timestamp) && timestamp <= Date.now();
}

async function cleanupExpiredFiles(env) {
  let cursor;
  let deleted = 0;

  do {
    const result = await env.BUCKET.list({
      prefix: "files/",
      limit: 1000,
      cursor,
      include: ["customMetadata"],
    });

    const keys = [];

    for (const object of result.objects) {
      const expiresAt = object.customMetadata?.expiresAt;
      if (!expiresAt || expiresAt === "never") continue;

      const timestamp = Number(expiresAt);
      if (Number.isFinite(timestamp) && timestamp <= Date.now()) {
        keys.push(object.key);
      }
    }

    if (keys.length) {
      await env.BUCKET.delete(keys);
      deleted += keys.length;
    }

    cursor = result.truncated ? result.cursor : undefined;
  } while (cursor);

  console.log(`Expired cleanup deleted ${deleted} files.`);
}

/* ============================================================
   HELPERS
   ============================================================ */

function generateId() {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) =>
    byte.toString(16).padStart(2, "0")
  ).join("");
}

function sanitizeFilename(filename) {
  let name = String(filename || "file");
  name = name.replace(/[/\\]/g, "_");
  name = name.replace(/[\r\n"]/g, "_");
  name = name.replace(/[\x00-\x1F\x7F]/g, "_");
  name = name.slice(0, 255);
  return name || "file";
}

function buildContentDisposition(filename, download = false) {
  const safe = sanitizeFilename(filename);
  return `${download ? "attachment" : "inline"}; filename="${safe}"; filename*=UTF-8''${encodeURIComponent(safe)}`;
}

function formatBytes(bytes) {
  bytes = Number(bytes) || 0;
  if (!bytes) return "0 B";

  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  const index = Math.min(
    Math.floor(Math.log(bytes) / Math.log(1024)),
    units.length - 1
  );

  return (
    (bytes / Math.pow(1024, index)).toFixed(index === 0 ? 0 : 2) +
    " " +
    units[index]
  );
}

function htmlEscape(value) {
  return String(value == null ? "" : value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function relativeTime(timestamp) {
  if (!timestamp) return "no expiry";

  const when = typeof timestamp === "number" ? timestamp : Date.parse(String(timestamp));
  if (!Number.isFinite(when)) return "no expiry";

  const diff = when - Date.now();
  if (diff <= 0) return "expired";

  const minutes = Math.floor(diff / 60000);
  const hours = Math.floor(diff / 3600000);

  if (hours < 1) return `expires in ${Math.max(1, minutes)} min`;
  if (hours < 48) return `expires in ${hours} h`;
  return `expires in ${Math.floor(hours / 24)} d`;
}

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      ...CORS_HEADERS,
      ...SECURITY_HEADERS,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

/* ============================================================
   SHARED SHELL + ART
   ============================================================ */

const FAVICON =
  '<link rel="icon" href="data:image/svg+xml,' +
  '%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 32 32%27%3E' +
  '%3Crect width=%2732%27 height=%2732%27 rx=%277%27 fill=%27%232f7bf2%27/%3E' +
  '%3Cg fill=%27%23ffffff%27%3E%3Crect x=%2711%27 y=%275%27 width=%2710%27 height=%273%27/%3E' +
  '%3Crect x=%278%27 y=%278%27 width=%2716%27 height=%2716%27 rx=%272%27/%3E%3C/g%3E' +
  '%3Cg fill=%27%232f7bf2%27%3E%3Crect x=%2712%27 y=%2713%27 width=%273%27 height=%275%27/%3E' +
  '%3Crect x=%2718%27 y=%2713%27 width=%273%27 height=%275%27/%3E%3C/g%3E%3C/svg%3E">';

const FONTS =
  '<link rel="preconnect" href="https://api.fontshare.com">' +
  '<link rel="preconnect" href="https://cdn.fontshare.com" crossorigin>' +
  '<link rel="preconnect" href="https://fonts.googleapis.com">' +
  '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>' +
  '<link href="https://api.fontshare.com/v2/css?f%5B%5D=general-sans@400,500,600,700&display=swap" rel="stylesheet">' +
  '<link href="https://fonts.googleapis.com/css2?family=Geist+Mono:wght@400;500&family=Pixelify+Sans:wght@400;500&display=swap" rel="stylesheet">';

const JK_STYLE = "/* ==========================================================================\n   content delivery — dusk-style system\n   white canvas, near-black ink, wash surfaces, pixel scenery\n   ========================================================================== */\n\n:root{\n  --bg:#ffffff;\n  --ink:#131316;\n  --ink-2:#44444d;\n  --ink-3:#55555f;\n  --text:#4b4b55;\n  --wash:#f5f5f3;\n  --wash-2:#eeeeeb;\n  --wash-3:#e6e6e2;\n  --line:#e9e9e6;\n  --line-2:#f1f1ee;\n\n  --blue:#2f7bf2;\n  --blue-d:#1f63d6;\n  --blue-t:#e2f3ff;\n  --lemon:#fff5bf;\n  --pink:#ffe7ef;\n  --lime:#eef8c6;\n  --lilac:#cdbcff;\n  --green:#1fb866;\n  --green-t:#e3f6ea;\n  --red:#d93a30;\n  --red-t:#ffe9e7;\n\n  --shadow-win:0 40px 90px -30px rgba(10,60,120,.55);\n  --shadow-card:0 18px 40px -16px rgba(0,0,0,.25);\n  --shadow-soft:0 24px 50px -30px rgba(10,60,120,.5);\n\n  --f:\"General Sans\",\"Segoe UI\",system-ui,-apple-system,sans-serif;\n  --m:\"Geist Mono\",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;\n  --px:\"Pixelify Sans\",\"Geist Mono\",ui-monospace,monospace;\n\n  /* legacy aliases still referenced by client scripts */\n  --amber:var(--blue);\n  --amber-30:#bcd6ff;\n  --glass:#ffffff;\n  --glass-3:var(--wash-2);\n  --mute:var(--ink-3);\n  --bad:var(--red);\n\n  color-scheme:light;\n}\n\n*[hidden]{display:none!important}\n*,*::before,*::after{box-sizing:border-box}\nhtml{-webkit-text-size-adjust:100%;scroll-behavior:smooth;scroll-padding-top:24px}\nbody{\n  margin:0;background:var(--bg);color:var(--ink);\n  font:500 16px/1.55 var(--f);letter-spacing:-.005em;\n  -webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility;\n  min-height:100vh;display:flex;flex-direction:column;\n  overflow-x:hidden;\n}\nmain{flex:1;min-width:0}\n::selection{background:var(--lilac);color:var(--ink)}\n:focus-visible{outline:2.5px solid var(--blue);outline-offset:3px;border-radius:6px}\na{color:inherit;text-decoration:none}\np{margin:0}\nimg,svg{max-width:100%}\nh1,h2,h3,h4{margin:0;font-weight:500;letter-spacing:-.03em;line-height:1.05;text-wrap:balance}\nbutton{font:inherit;color:inherit}\n.skip{position:absolute;left:-9999px;top:8px;z-index:99;background:var(--ink);color:#fff;padding:10px 16px;border-radius:999px;font-weight:500}\n.skip:focus{left:12px}\n.vh{position:absolute;width:1px;height:1px;margin:-1px;padding:0;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}\n.mono{font-family:var(--m);font-variant-numeric:tabular-nums;letter-spacing:-.01em}\n.wrap{max-width:1208px;margin:0 auto;padding:0 24px;min-width:0}\n\n/* ---------- buttons ---------- */\n.btn{\n  display:inline-flex;align-items:center;justify-content:center;gap:9px;\n  min-height:44px;padding:0 20px;border:0;border-radius:999px;\n  background:var(--wash);color:var(--ink);font:500 15.5px/1 var(--f);letter-spacing:-.01em;\n  cursor:pointer;white-space:nowrap;\n  transition:background .18s ease,color .18s ease,transform .16s cubic-bezier(.2,.9,.3,1),box-shadow .18s ease;\n}\n.btn:hover{background:var(--wash-2)}\n.btn:active{transform:scale(.975)}\n.btn:disabled{opacity:.45;cursor:default;transform:none}\n.btn.dark{background:var(--ink);color:#fff}\n.btn.dark:hover{background:#26262c}\n.btn.blue{background:var(--blue);color:#fff}\n.btn.blue:hover{background:var(--blue-d)}\n.btn.sm{min-height:34px;padding:0 14px;font-size:14px}\n.btn.ghost{background:transparent;box-shadow:inset 0 0 0 1px var(--line)}\n.btn.ghost:hover{background:var(--wash)}\n.btn.dng{background:var(--red-t);color:var(--red)}\n.btn.dng:hover{background:#ffdcd8}\n.btn .ar{display:inline-block;transition:transform .2s ease}\n.btn:hover .ar{transform:translateX(3px)}\n.ib{\n  width:34px;height:34px;display:grid;place-items:center;border:0;border-radius:50%;\n  background:var(--wash);color:var(--ink-2);cursor:pointer;flex:none;\n  transition:background .16s ease,color .16s ease;\n}\n.ib:hover{background:var(--wash-3);color:var(--ink)}\n.ib svg{width:16px;height:16px}\n\n/* ---------- header ---------- */\n.bar{\n  max-width:1240px;margin:0 auto;padding:18px 24px;display:flex;align-items:center;gap:16px;\n  position:relative;z-index:60;\n}\n.brand{display:inline-flex;align-items:center;gap:8px;font:500 17px/1.55 var(--f);letter-spacing:-.02em;white-space:nowrap}\n.brand .mk{width:28px;height:28px;display:block;flex:none;border-radius:8px;overflow:hidden}\n.bar nav{display:flex;align-items:center;gap:2px;margin-left:auto}\n.bar nav a{display:inline-block;padding:8px 12px;border-radius:999px;font:500 15px/1.55 var(--f);letter-spacing:-.01em;color:var(--ink)}\n.bar nav a:hover{background:var(--wash)}\n.bar nav a.on{background:var(--wash);color:var(--ink)}\n.bar nav a.cta{margin-left:8px;padding:9px 16px;background:var(--ink);color:#fff;border-radius:999px;transition:background .18s ease}\n.bar nav a.cta:hover{background:#26262c}\ndetails.menu{display:none;position:relative;margin-left:6px}\ndetails.menu>summary{\n  list-style:none;width:44px;height:44px;border-radius:50%;background:var(--wash);\n  display:grid;place-items:center;cursor:pointer;\n}\ndetails.menu>summary::-webkit-details-marker{display:none}\n.burger{position:relative;display:block;width:16px;height:12px}\n.burger i{position:absolute;left:0;width:16px;height:1.8px;border-radius:1px;background:var(--ink);transition:transform .2s ease,opacity .2s ease}\n.burger i:nth-child(1){top:0}\n.burger i:nth-child(2){top:5.1px}\n.burger i:nth-child(3){top:10.2px}\ndetails.menu[open] .burger i:nth-child(1){transform:translateY(5.1px) rotate(45deg)}\ndetails.menu[open] .burger i:nth-child(2){opacity:0;transform:scaleX(.4)}\ndetails.menu[open] .burger i:nth-child(3){transform:translateY(-5.1px) rotate(-45deg)}\ndetails.menu>nav{\n  position:absolute;right:0;top:calc(100% + 12px);width:236px;\n  display:grid;gap:2px;padding:8px;background:#fff;border-radius:22px;\n  box-shadow:var(--shadow-card);z-index:80;\n}\ndetails.menu>nav a,details.menu>nav button.mnav{display:flex;align-items:center;min-height:48px;padding:0 14px;border:0;border-radius:14px;font-size:17px;color:var(--ink);background:transparent;text-align:left;width:100%;cursor:pointer;font-family:inherit}\ndetails.menu>nav button.mnav.danger{color:var(--red)}\ndetails.menu>nav button.mnav:hover{background:var(--wash)}\ndetails.menu>nav a:hover,details.menu>nav a:focus-visible{background:var(--wash)}\ndetails.menu>nav a.cta{margin:4px 0 0;justify-content:center;background:var(--ink);color:#fff}\n\n/* ---------- hero ---------- */\n.hero{padding:68px 24px 0;text-align:center;position:relative}\n.avail{\n  display:inline-flex;align-items:center;gap:10px;padding:9px 16px;border-radius:999px;\n  background:var(--wash);font-size:14px;line-height:1;color:var(--ink);\n}\n.avail b{font-weight:500;display:inline-flex;align-items:center;gap:6px;color:var(--ink-3)}\n.avail .dot{width:5px;height:5px;border-radius:50%;background:var(--green);flex:none}\n.avail i{width:3px;height:3px;border-radius:50%;background:var(--ink-3);flex:none}\n.avail span{display:inline-flex;align-items:center;gap:6px;color:var(--ink-3)}\n.avail span em{font-style:normal;color:var(--ink)}\n.hero h1{\n  margin:30px auto 0;max-width:1100px;\n  font-size:clamp(46px,7.4vw,106px);font-weight:500;line-height:.95;letter-spacing:-.05em;\n  color:var(--ink);\n}\n.hero h1 em{font-style:normal;color:var(--ink)}\nhero-sprite,shell-sprite{display:inline-block;width:var(--sprite-size,56px);height:var(--sprite-size,56px);vertical-align:-.11em;color:var(--sprite-ink,#2f7bf2);line-height:0;margin:0 .02em;flex:none}\nshell-sprite button{display:block;width:100%;height:100%;padding:0;border:0;background:transparent;color:inherit;cursor:pointer;touch-action:manipulation}\nshell-sprite button:focus-visible{outline:2.5px solid var(--blue);outline-offset:4px;border-radius:10px}\nshell-sprite svg{display:block;width:100%;height:100%;overflow:visible}\nshell-sprite [data-body],shell-sprite [data-eyes]{transform-box:fill-box;transform-origin:center}\nshell-sprite [data-body]{transform-origin:center bottom}\nshell-sprite[data-happy] [data-eyes]{transform:scaleY(.42)}\nh1 shell-sprite{--sprite-size:max(.8em,44px)}\n.lede{\n  margin:22px auto 0;max-width:640px;font-size:17.5px;line-height:1.62;color:var(--text);letter-spacing:-.01em;\n}\n.lede .ms{display:inline-flex;align-items:center;gap:5px;padding:1px 8px 1px 7px;margin:0 1px;border-radius:7px;background:#f0f0ec;font-size:15px;font-weight:500;line-height:1.5;color:var(--ink);white-space:nowrap;vertical-align:1px}\n.lede .ms svg{width:15px;height:15px;flex:none}\n.actions{display:flex;flex-wrap:wrap;justify-content:center;gap:10px;margin:30px auto 0}\n.actions .btn{min-height:48px;padding:0 22px;font-size:16px}\n.hint{margin:18px auto 0;font-size:14px;color:var(--ink-2)}\n\n/* ---------- stage / window ---------- */\n.stage-wrap{max-width:1388px;margin:52px auto 0;padding:0 24px}\n.stage{\n  position:relative;border-radius:28px;overflow:hidden;padding:58px 32px 72px;\n  background:#29a9f2;isolation:isolate;\n}\n.stage .sky{position:absolute;inset:0;width:100%;height:100%;z-index:0}\n.stage-in{position:relative;z-index:2}\n.win-wrap{position:relative}\n.peek{\n  position:absolute;right:11%;bottom:calc(100% - 22px);z-index:1;display:flex;align-items:flex-end;gap:10px;pointer-events:none;\n}\n.peek shell-sprite{pointer-events:auto;--sprite-size:clamp(34px,3.7vw,48px)}\n.peek shell-sprite svg{filter:drop-shadow(0 1px 0 rgba(10,60,120,.10))}\n.win{\n  position:relative;z-index:2;background:#fcfcfc;border-radius:16px;overflow:hidden;\n  box-shadow:var(--shadow-win);\n}\n.win-bar{\n  display:flex;align-items:center;gap:12px;padding:0 14px;height:40px;background:#f4f4f2;\n  border-bottom:1px solid #ededea;position:relative;\n}\n.lights{display:flex;gap:8px;flex:none}\n.lights i{width:12px;height:12px;border-radius:50%;display:block}\n.lights i:nth-child(1){background:#ff5f57}\n.lights i:nth-child(2){background:#febc2e}\n.lights i:nth-child(3){background:#28c840}\n.win-title{position:absolute;left:50%;transform:translateX(-50%);font:500 13px/1 var(--f);color:var(--ink-2);letter-spacing:-.01em;white-space:nowrap}\n.win-note{margin-left:auto;font:400 12px/1 var(--m);color:var(--ink-3);white-space:nowrap}\n.win-body{padding:20px}\n.dropzone{\n  position:relative;border-radius:20px;background:var(--wash);\n  padding:34px 26px;display:grid;grid-template-columns:auto minmax(0,1fr) auto;align-items:center;gap:22px;\n  cursor:pointer;transition:background .18s ease,box-shadow .18s ease;\n}\n.dropzone:hover{background:#f0f0ec}\n.dropzone.over{background:var(--blue-t);box-shadow:inset 0 0 0 2px var(--blue)}\n.dropzone input{position:absolute;inset:0;width:100%;height:100%;opacity:0;cursor:pointer}\n.dz-icon{width:52px;height:52px;border-radius:16px;background:#fff;display:grid;place-items:center;color:var(--blue);flex:none;box-shadow:0 1px 0 rgba(0,0,0,.04)}\n.dz-icon svg{width:24px;height:24px}\n.dz-say{min-width:0}\n.dz-say b{display:block;font-size:19px;font-weight:500;letter-spacing:-.02em;color:var(--ink)}\n.dz-say em{display:block;font-style:normal;font-size:14.5px;color:var(--ink-3);margin-top:3px}\n.dz-go{white-space:nowrap}\n.facts{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}\n.facts span{\n  display:inline-flex;align-items:center;gap:6px;padding:6px 12px;border-radius:999px;\n  background:#fff;box-shadow:inset 0 0 0 1px var(--line);\n  font-size:13px;color:var(--ink-3);white-space:nowrap;\n}\n.facts b{font-weight:500;color:var(--ink)}\n.facts svg{width:13px;height:13px;flex:none;color:var(--blue)}\n\n/* queue + saved links */\n.queue{display:grid;gap:8px;margin-top:12px}\n.q{\n  display:grid;grid-template-columns:minmax(0,1fr) auto;gap:12px;align-items:center;\n  padding:12px 14px;border-radius:14px;background:var(--wash);\n  animation:rise .34s cubic-bezier(.16,1,.3,1) both;\n}\n.q .nm{font-size:14.5px;font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.q .sub{font-size:12.5px;color:var(--ink-3);margin-top:3px;display:flex;gap:10px;align-items:center}\n.q .meter{width:110px;height:3px;border-radius:2px;background:#e2e2de;overflow:hidden}\n.q .meter i{display:block;height:100%;width:0;background:var(--blue);transition:width .25s ease}\n.q .err{grid-column:1/-1;color:var(--red);font-size:12.5px;margin-top:2px}\n.q.failed{background:var(--red-t)}\n@keyframes rise{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}\n\n.links-panel{margin-top:14px;border-radius:18px;background:#fff;box-shadow:inset 0 0 0 1px var(--line);overflow:hidden}\n.links-head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 16px;border-bottom:1px solid var(--line-2)}\n.links-head b{font-size:14px;font-weight:500}\n.links-head em{display:block;font-style:normal;font-size:12px;color:var(--ink-3);margin-top:1px}\n.slip{display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:12px;padding:12px 16px;border-top:1px solid var(--line-2);animation:rise .34s cubic-bezier(.16,1,.3,1) both}\n.slip:first-child{border-top:0}\n.slip .nm{font-size:14.5px;font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.slip .sub{font-size:12px;color:var(--ink-3);margin-top:2px;font-family:var(--m)}\n.slip .sub b{color:var(--blue);font-weight:400}\n.acts{display:flex;gap:6px;flex:none}\n.acts .ib{background:var(--wash)}\n.acts .ib:hover{background:var(--blue-t);color:var(--blue-d)}\n\n/* ---------- compatibility rail ---------- */\n.rail{max-width:1208px;margin:44px auto 0;padding:0 24px;display:flex;flex-wrap:wrap;gap:16px 40px;align-items:center}\n.rail>p{font-size:15.5px;color:var(--ink);flex:none}\n.rail ul{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:12px 26px;flex:1;min-width:0}\n.rail li{display:flex;align-items:center;gap:8px;font:400 14.5px/1 var(--m);color:var(--ink-2)}\n.rail li .v{font-size:12px;font-weight:500;padding:3px 6px;border-radius:6px;background:var(--wash);color:var(--ink-2)}\n.rail li .v.put{background:var(--blue-t);color:var(--blue-d)}\n.rail li .v.get{background:var(--lime);color:#3f6b00}\n.rail li .v.del{background:var(--pink);color:#a3235c}\n\n/* ---------- sections ---------- */\n.sec{max-width:1208px;margin:150px auto 0;padding:0 24px;min-width:0}\n.sec-head{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,.72fr);gap:64px;align-items:start}\n.sec-head h2{font-size:clamp(32px,4.2vw,56px);font-weight:500;letter-spacing:-.035em;line-height:1.02}\n.sec-head>p{padding-top:38px;font-size:19px;line-height:1.5;color:var(--text);max-width:46ch}\n.sec-head.single{display:block;max-width:760px}\n.sec-head.single p{margin-top:18px;padding-top:0}\n.eyebrow{\n  display:inline-flex;align-items:center;gap:8px;font:400 12px/1 var(--m);letter-spacing:.14em;\n  text-transform:uppercase;color:var(--ink-3);margin-bottom:18px;\n}\n.eyebrow:before{content:\"\";width:18px;height:1.5px;background:var(--blue);display:block}\n\n/* statement */\n.statement{max-width:1208px;margin:150px auto 0;padding:0 24px}\n.statement p{\n  font-size:clamp(28px,4.4vw,56px);line-height:1.12;letter-spacing:-.035em;font-weight:500;\n  max-width:21.5em;color:var(--ink);text-wrap:balance;\n}\n.statement .stk{display:inline-block;height:1em;width:auto;vertical-align:-.08em}\n.statement .stk.clk{transform:rotate(-6deg)}\n.statement .stk.cld{transform:rotate(5deg);vertical-align:-.13em}\n\n/* lifetime */\n.life-grid{display:grid;grid-template-columns:minmax(0,.78fr) minmax(0,1.22fr);gap:16px;margin-top:48px;align-items:stretch}\n.card{background:var(--wash);border-radius:28px;padding:30px;min-width:0}\n.card.tight{padding:26px}\n.card h3{font-size:24px;font-weight:500;letter-spacing:-.025em}\n.card .sub{margin-top:8px;font-size:15.5px;color:var(--text);line-height:1.5}\n.locked{display:flex;flex-direction:column;gap:18px}\n.locked .big{display:flex;align-items:baseline;gap:12px}\n.locked .big b{font-size:64px;line-height:.9;font-weight:500;letter-spacing:-.04em;color:var(--ink)}\n.locked .big span{font:400 13px/1.4 var(--m);color:var(--ink-3)}\n.locked .lock-tag{\n  display:inline-flex;align-items:center;gap:7px;align-self:flex-start;padding:7px 12px;border-radius:999px;\n  background:#fff;font:400 11.5px/1 var(--m);letter-spacing:.1em;text-transform:uppercase;color:var(--ink-2);\n}\n.locked .lock-tag svg{width:13px;height:13px;color:var(--blue)}\n.locked .note{font-size:14px;color:var(--ink-3);line-height:1.55}\n.locked .note b{color:var(--ink);font-weight:500}\n\n.life-list{display:grid;gap:3px;margin-top:14px}\n.life{\n  display:grid;grid-template-columns:44px minmax(0,1fr) minmax(0,140px);\n  align-items:center;column-gap:12px;\n  width:100%;min-height:34px;text-align:left;padding:6px 12px;border:0;border-radius:10px;background:#fff;\n  cursor:pointer;transition:background .16s ease,box-shadow .16s ease;\n}\n.life:hover{background:#fbfbf9}\n.life .t{grid-column:1;font:500 13.5px/1 var(--m);color:var(--ink);letter-spacing:-.01em}\n.life .bar{grid-column:2;position:relative;height:12px;display:flex;align-items:center}\n.life .bar:before{\n  content:\"\";position:absolute;left:0;right:0;top:50%;height:2px;border-radius:2px;\n  background:var(--wash-2);transform:translateY(-50%);\n}\n.life .bar i{position:relative;height:7px;border-radius:2px;background:#d7ccf9;min-width:5px;transition:background .16s ease,height .16s ease}\n.life .d{grid-column:3;font-size:11.5px;line-height:1.2;color:var(--ink-3);text-align:right;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.life[aria-pressed=\"true\"]{background:#fff;box-shadow:inset 0 0 0 2px var(--ink)}\n.life[aria-pressed=\"true\"] .bar i{background:var(--blue);height:10px}\n.life[aria-pressed=\"true\"] .t{color:var(--ink)}\n.life[aria-pressed=\"true\"] .d{color:var(--ink-2)}\n.readout{\n  display:flex;flex-wrap:wrap;align-items:baseline;gap:8px 16px;margin-top:18px;padding-top:16px;\n  border-top:1px solid var(--line);font-size:14px;color:var(--ink-2);\n}\n.readout b{font-family:var(--m);font-weight:400;color:var(--ink);font-variant-numeric:tabular-nums}\n.readout .sep{width:1px;height:12px;background:var(--line);align-self:center}\n\n/* four moments */\n.moments{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-top:48px}\n.moment{\n  display:flex;flex-direction:column;background:var(--wash);border-radius:28px;padding:30px;min-width:0;\n}\n.moment h3{font-size:22px;font-weight:500;letter-spacing:-.025em}\n.moment p{margin-top:8px;font-size:16px;line-height:1.5;color:var(--text);max-width:34ch}\n.fig{\n  margin:auto 0 0;padding:16px;background:#fff;border-radius:20px;min-height:186px;\n  display:flex;flex-direction:column;justify-content:center;gap:10px;\n}\n.fig.hang{margin-top:18px}\n.fig .cap{font:400 11px/1 var(--m);letter-spacing:.12em;text-transform:uppercase;color:var(--ink-3)}\n.fig .row{display:flex;align-items:center;gap:10px}\n.fig .pillrow{display:flex;gap:6px;flex-wrap:wrap}\n.fig .tagx{display:inline-flex;align-items:center;gap:5px;padding:5px 9px;border-radius:999px;background:var(--wash);font-size:12px;color:var(--ink-2)}\n.fig .tagx.on{background:var(--blue-t);color:var(--blue-d)}\n\n/* paste figure */\n.fig .paste{\n  border-radius:14px;background:var(--wash);padding:16px;display:grid;gap:6px;text-align:center;\n}\n.fig .paste b{font-size:15px;font-weight:500}\n.fig .paste span{font-size:12.5px;color:var(--ink-3)}\n.fig .paste kbd{\n  justify-self:center;font:400 11.5px/1 var(--m);padding:5px 8px;border-radius:6px;background:#fff;color:var(--ink-2);\n  box-shadow:0 1px 0 var(--line);\n}\n\n/* link figure */\n.fig .linkrow{\n  display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:8px;\n  padding:9px 9px 9px 12px;border-radius:12px;background:var(--wash);\n}\n.fig .linkrow code{font:400 13px/1 var(--m);color:var(--ink);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n.fig .linkrow .cc{font:400 11.5px/1 var(--f);padding:7px 10px;border-radius:999px;background:#fff;box-shadow:inset 0 0 0 1px var(--line)}\n.fig .tiny{font:400 11px/1 var(--m);color:var(--ink-3);letter-spacing:.02em}\n\n/* range figure */\n.fig .track{position:relative;height:8px;border-radius:3px;background:var(--wash-2);overflow:hidden}\n.fig .track i{position:absolute;top:0;bottom:0;left:0;width:34%;background:var(--blue);border-radius:3px}\n.fig .track u{position:absolute;top:0;bottom:0;left:34%;width:12%;background:var(--lilac)}\n.fig .seeks{display:flex;justify-content:space-between;font:400 11px/1 var(--m);color:var(--ink-3)}\n.fig .bytes{display:flex;gap:6px}\n.fig .bytes span{font:400 11px/1 var(--m);padding:5px 7px;border-radius:6px;background:var(--wash);color:var(--ink-2)}\n.fig .bytes span.on{background:var(--lime);color:#3f6b00}\n\n/* bulk figure */\n.fig .brow{display:grid;grid-template-columns:16px minmax(0,1fr) auto;align-items:center;gap:9px;padding:6px 0;border-bottom:1px solid var(--line-2);font-size:13px}\n.fig .brow:last-child{border-bottom:0}\n.fig .brow i{width:15px;height:15px;border-radius:4px;box-shadow:inset 0 0 0 1.5px var(--line);display:block}\n.fig .brow.on i{background:var(--blue);box-shadow:none;position:relative}\n.fig .brow.on i:after{content:\"\";position:absolute;left:4px;top:3px;width:5px;height:8px;border:2px solid #fff;border-top:0;border-left:0;transform:rotate(42deg)}\n.fig .brow b{font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.fig .brow span{font:400 11.5px/1 var(--m);color:var(--ink-3)}\n.fig .bulkbar{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-top:6px;padding:8px 10px;border-radius:10px;background:var(--lemon);font-size:12px}\n.fig .bulkbar em{font-style:normal;font-weight:500}\n\n/* ---------- api panel ---------- */\n.api-shell{\n  margin-top:48px;background:var(--wash);border-radius:28px;padding:10px;min-width:0;\n}\n.api{background:#fff;border-radius:20px;overflow:hidden;min-width:0}\n.tabs{display:flex;gap:4px;overflow-x:auto;padding:8px;border-bottom:1px solid var(--line-2);scrollbar-width:none}\n.tabs::-webkit-scrollbar{display:none}\n.tab{\n  display:inline-flex;align-items:center;gap:9px;padding:9px 14px;border:0;border-radius:999px;\n  background:transparent;color:var(--ink-2);font:400 13px/1 var(--m);cursor:pointer;white-space:nowrap;\n  transition:background .16s ease,color .16s ease;\n}\n.tab .v{font:500 10px/1 var(--m);letter-spacing:.08em;padding:3px 5px;border-radius:5px;background:var(--wash);color:var(--ink-2)}\n.tab .v.put{background:var(--blue-t);color:var(--blue-d)}\n.tab .v.get{background:var(--lime);color:#3f6b00}\n.tab .v.del{background:var(--pink);color:#a3235c}\n.tab:hover{background:var(--wash)}\n.tab[aria-selected=\"true\"]{background:var(--ink);color:#fff}\n.tab[aria-selected=\"true\"] .v{background:rgba(255,255,255,.16);color:#fff}\n.pane{padding:20px;display:grid;gap:16px;min-width:0}\n.pane>*{min-width:0}\n.req{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:16px;min-width:0}\n.req>div{min-width:0}\n.lbl{font:400 11px/1 var(--m);letter-spacing:.12em;text-transform:uppercase;color:var(--ink-3);margin-bottom:8px;display:flex;align-items:center;justify-content:space-between;gap:8px}\npre{\n  margin:0;padding:16px;border-radius:14px;background:var(--wash);overflow-x:auto;\n  font:13px/1.7 var(--m);color:var(--ink-2);tab-size:2;position:relative;\n}\npre .a{color:var(--blue-d)}\npre .s{color:var(--ink)}\npre .n{color:#8a5a00}\npre .k{color:#7a4bd0}\n.cp{\n  font:400 10.5px/1 var(--f);padding:5px 9px;border-radius:999px;background:#fff;color:var(--ink-2);\n  border:0;box-shadow:inset 0 0 0 1px var(--line);cursor:pointer;letter-spacing:0;text-transform:none;\n}\n.cp:hover{color:var(--ink);box-shadow:inset 0 0 0 1px var(--wash-3)}\n\n/* ---------- masked word ---------- */\n.mask-sec{max-width:1208px;margin:150px auto 0;padding:0 24px;text-align:center}\n.mask-sec h2{font-size:clamp(26px,3.2vw,40px);font-weight:500;letter-spacing:-.03em;max-width:22ch;margin:0 auto}\n.mask-word{display:block;width:100%;max-width:860px;height:auto;margin:26px auto 0}\n.mask-facts{display:flex;flex-wrap:wrap;justify-content:center;gap:12px 28px;margin-top:26px;font-size:15px;color:var(--ink-2)}\n.mask-facts span{display:inline-flex;align-items:center;gap:7px}\n.mask-facts span:before{content:\"\";width:6px;height:6px;border-radius:2px;background:var(--blue);display:block}\n\n/* ---------- steps ---------- */\n.steps{list-style:none;margin:48px 0 0;padding:0;display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px}\n.step{\n  display:flex;flex-direction:column;gap:10px;background:var(--wash);border-radius:16px;\n  padding:22px 22px 34px;min-width:0;position:relative;\n  clip-path:polygon(0 0,calc(100% - 16px) 0,100% 16px,100% 100%,0 100%);\n  box-shadow:0 -8px 0 0 var(--tone) inset;\n}\n.step:nth-child(1){--tone:#c2ecfc}\n.step:nth-child(2){--tone:#fff3a0}\n.step:nth-child(3){--tone:#d0cefb}\n.step:nth-child(4){--tone:#e2fb93}\n.step .n{font:500 46px/1 var(--f);letter-spacing:-.04em;color:var(--ink)}\n.step h3{font-size:19px;font-weight:600;letter-spacing:-.02em}\n.step p{font-size:15.5px;line-height:1.5;color:var(--ink-3)}\n.step code{font:400 13px/1 var(--m);color:var(--blue-d)}\n\n/* ---------- faq ---------- */\n.faq{display:grid;grid-template-columns:minmax(0,5fr) minmax(0,7fr);gap:48px;align-items:start;margin-top:0}\n.faq-side h2{font-size:clamp(32px,4vw,56px);font-weight:500;letter-spacing:-.035em}\n.faq-side p{margin-top:20px;font-size:17px;color:var(--text);max-width:34ch}\n.faq-side shell-sprite{--sprite-size:112px;display:block;margin-top:34px}\n.qs{display:grid;gap:8px}\n.qs details{background:var(--wash);border-radius:24px;transition:background .16s ease}\n.qs details[open]{background:var(--wash-2)}\n.qs summary{\n  display:flex;align-items:center;justify-content:space-between;gap:16px;cursor:pointer;\n  padding:18px 16px 18px 26px;border-radius:24px;list-style:none;\n  font-size:18.5px;font-weight:500;letter-spacing:-.02em;color:var(--ink);\n}\n.qs summary::-webkit-details-marker{display:none}\n.qs summary:focus-visible{outline:2.5px solid var(--blue);outline-offset:-2px}\n.qs .plus{\n  width:34px;height:34px;border-radius:50%;background:#fff;display:grid;place-items:center;flex:none;\n  transition:transform .18s ease;\n}\n.qs .plus:before,.qs .plus:after{content:\"\";position:absolute;background:var(--ink);border-radius:1px}\n.qs .plus{position:relative}\n.qs .plus:before{width:13px;height:1.8px}\n.qs .plus:after{width:1.8px;height:13px;transition:transform .18s ease,opacity .18s ease}\n.qs details[open] .plus{transform:rotate(45deg)}\n.qs details[open] .plus:after{opacity:1}\n.qs .a{padding:0 70px 24px 26px;font-size:16px;line-height:1.55;color:var(--text);max-width:56ch}\n.qs .a code{font:400 13.5px/1 var(--m);color:var(--ink);background:#fff;padding:2px 6px;border-radius:5px}\n\n/* ---------- sign-in ---------- */\n.signin{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,.86fr);gap:16px;margin-top:48px;align-items:stretch}\n.signin .copy{background:var(--wash);border-radius:28px;padding:34px;display:flex;flex-direction:column;justify-content:center}\n.signin .copy h3{font-size:26px;font-weight:500;letter-spacing:-.025em}\n.signin .copy p{margin-top:10px;font-size:16px;color:var(--text);max-width:38ch}\n.signin .copy ul{list-style:none;padding:0;margin:22px 0 0;display:grid;gap:10px}\n.signin .copy li{display:flex;align-items:center;gap:10px;font-size:15px;color:var(--ink-2)}\n.signin .copy li:before{content:\"\";width:7px;height:7px;border-radius:2px;background:var(--lilac);flex:none}\n.signin .copy li:nth-child(2):before{background:var(--blue-t)}\n.signin .copy li:nth-child(3):before{background:var(--lemon)}\n.signin .copy li:nth-child(4):before{background:var(--lime)}\n.form-card{background:#fff;border-radius:28px;box-shadow:inset 0 0 0 1px var(--line);padding:30px;display:flex;flex-direction:column;justify-content:center}\n.form-card h3{font-size:21px;font-weight:500;letter-spacing:-.02em}\n.form-card .help{margin-top:6px;font-size:14px;color:var(--ink-3)}\n.form-card .help code{font:400 12.5px/1 var(--m);color:var(--blue-d);background:var(--blue-t);padding:2px 6px;border-radius:5px}\n.fld{margin-top:20px}\n.lbl{display:block}\n.fld>label{display:block;font-size:13px;font-weight:500;color:var(--ink-2);margin-bottom:7px}\n.inp{display:flex;gap:8px;align-items:center;position:relative}\ninput[type=password],input[type=text],input[type=search],select{\n  width:100%;min-width:0;height:48px;padding:0 14px;border:0;border-radius:14px;\n  background:var(--wash);color:var(--ink);font:400 15px/1 var(--m);\n  box-shadow:inset 0 0 0 1px transparent;transition:background .16s ease,box-shadow .16s ease;\n}\ninput[type=password]:focus,input[type=text]:focus,input[type=search]:focus,select:focus{\n  outline:none;background:#fff;box-shadow:inset 0 0 0 2px var(--blue);\n}\ninput::placeholder{color:#9a9aa1}\n.inp .ib{position:absolute;right:4px;background:transparent}\n.inp .ib:hover{background:var(--wash)}\n.inp input{padding-right:48px}\n.err{display:none;margin-top:12px;padding:10px 12px;border-radius:12px;background:var(--red-t);color:var(--red);font-size:13.5px}\n.err.on{display:block}\n\n/* ---------- closing scene ---------- */\n.close{\n  position:relative;margin:150px auto 0;max-width:1440px;min-height:520px;border-radius:32px;overflow:hidden;\n  display:grid;place-items:center;padding:70px 24px 96px;text-align:center;background:#29a9f2;isolation:isolate;\n}\n.close .coast{position:absolute;inset:0;width:100%;height:100%;z-index:0}\n.close-in{position:relative;z-index:2;max-width:720px}\n.close h2{font-size:clamp(34px,5.2vw,64px);font-weight:500;letter-spacing:-.04em;color:#0b2438;line-height:1.02}\n.close p{margin-top:16px;font-size:17.5px;color:#0b2438;max-width:44ch;margin-left:auto;margin-right:auto}\n.close .actions{margin-top:26px}\n.close .btn.light{background:#fff;color:var(--ink)}\n.close .btn.light:hover{background:#f2f7fa}\n.close .btn.dark{background:#0b2438;color:#fff}\n.close .btn.dark:hover{background:#123048}\n.close .sub{margin-top:24px;font:400 12.5px/1.4 var(--m);color:#0b2438}\n\n/* ---------- footer ---------- */\nfooter{border-top:1px solid var(--line);margin-top:150px}\n.foot-in{max-width:1240px;margin:0 auto;padding:40px 24px 28px;display:grid;grid-template-columns:1.7fr repeat(3,1fr);gap:32px}\n.foot-brand p{margin-top:12px;font-size:14px;color:var(--ink-3);max-width:26ch;line-height:1.5}\n.foot-mail{display:inline-block;margin-top:14px;padding:4px 0;font-size:15px;color:var(--ink-2);border-bottom:1px solid var(--line)}\n.foot-mail:hover{color:var(--ink);border-color:var(--ink)}\n.foot-in h2{font:400 12.5px/1 var(--m);letter-spacing:.14em;text-transform:uppercase;color:var(--ink-2);margin:6px 0 14px}\n.foot-in a.fl{display:block;padding:4px 0;font-size:15px;color:var(--ink-2)}\n.foot-in a.fl:hover{color:var(--ink)}\n.foot-fine{max-width:1240px;margin:0 auto;padding:0 24px 28px;display:flex;flex-wrap:wrap;gap:8px 20px;font:400 12.5px/1.4 var(--m);color:var(--ink-2)}\n.foot-fine .sp{margin-left:auto}\n@media (max-width:560px){\n  .foot-fine{flex-direction:column;align-items:flex-start;gap:4px}\n  .foot-fine .sp{margin-left:0}\n}\n\n/* ---------- toast ---------- */\n.toast{\n  position:fixed;left:50%;bottom:24px;transform:translate(-50%,16px);opacity:0;pointer-events:none;\n  background:var(--ink);color:#fff;padding:12px 18px;border-radius:999px;font-size:14px;font-weight:500;\n  transition:.24s cubic-bezier(.16,1,.3,1);z-index:90;max-width:90vw;box-shadow:var(--shadow-card);\n}\n.toast.on{opacity:1;transform:translate(-50%,0)}\n.toast.bad{background:var(--red)}\n\n/* ==========================================================================\n   docs\n   ========================================================================== */\n.doc{max-width:1108px;margin:0 auto;padding:0 24px}\n.doc-h{padding:52px 0 0;max-width:820px}\n.doc-h h1{font-size:clamp(34px,5vw,58px);font-weight:500;letter-spacing:-.04em}\n.doc-h p{margin-top:16px;font-size:18px;line-height:1.5;color:var(--text)}\n.note{\n  margin-top:26px;display:flex;gap:12px;align-items:flex-start;padding:16px 18px;border-radius:18px;\n  background:var(--blue-t);font-size:15px;color:#123a63;line-height:1.5;\n}\n.note svg{width:17px;height:17px;flex:none;color:var(--blue-d);margin-top:2px}\n.note code{font:400 13px/1 var(--m);background:#fff;padding:2px 6px;border-radius:5px;color:var(--blue-d)}\n.grp{margin-top:52px;display:flex;align-items:center;gap:10px;font:400 12px/1 var(--m);letter-spacing:.16em;text-transform:uppercase;color:var(--ink-3)}\n.grp:after{content:\"\";flex:1;height:1px;background:var(--line)}\n.ep{margin-top:16px;background:var(--wash);border-radius:24px;padding:8px;min-width:0}\n.ep-in{background:#fff;border-radius:18px;overflow:hidden;min-width:0}\n.ep-h{display:flex;align-items:center;gap:12px;padding:14px 18px;flex-wrap:wrap}\n.ep-h .v{\n  font:500 10.5px/1 var(--m);letter-spacing:.08em;padding:5px 7px;border-radius:6px;flex:none;\n  background:var(--wash);color:var(--ink-2);\n}\n.ep-h .v.put{background:var(--blue-t);color:var(--blue-d)}\n.ep-h .v.post{background:var(--lilac);color:#3d2168}\n.ep-h .v.get{background:var(--lime);color:#3f6b00}\n.ep-h .v.del{background:var(--pink);color:#a3235c}\n.ep-h .p{font:400 14.5px/1.4 var(--m);color:var(--ink);overflow-wrap:anywhere}\n.ep-h .tag{margin-left:auto;font:400 10.5px/1 var(--m);letter-spacing:.1em;text-transform:uppercase;color:var(--ink-3);white-space:nowrap}\n.ep-b{padding:0 18px 18px}\n.ep-b>p{font-size:15.5px;line-height:1.55;color:var(--text);max-width:68ch;margin:0 0 16px}\n.ep-b>p:last-child{margin-bottom:0}\n.ep-b code{font:400 13px/1 var(--m);color:var(--blue-d);background:var(--blue-t);padding:2px 6px;border-radius:5px}\n.ep-b .lbl{margin-top:16px}\n.ep-cols{display:grid;grid-template-columns:1fr 1fr;gap:12px;min-width:0}\n.ep-cols>*{min-width:0}\n.tablewrap-x{overflow-x:auto;margin-top:16px;-webkit-overflow-scrolling:touch}\ntable.exp{width:100%;min-width:420px;border-collapse:separate;border-spacing:0;font-size:15px}\ntable.exp th{text-align:left;padding:10px 14px;font:400 10.5px/1.4 var(--m);letter-spacing:.12em;text-transform:uppercase;color:var(--ink-3);border-bottom:1px solid var(--line);font-weight:400}\ntable.exp td{padding:12px 14px;border-bottom:1px solid var(--line-2);color:var(--text)}\ntable.exp tr:last-child td{border-bottom:0}\ntable.exp td:first-child{font:400 13.5px/1 var(--m);color:var(--ink);width:110px}\ntable.exp td.fx{color:var(--ink)}\n.pill{display:inline-block;font:400 11.5px/1 var(--m);padding:4px 8px;border-radius:999px;background:var(--wash);color:var(--ink);white-space:nowrap}\n.pill.warn{background:var(--lemon);color:#6b5600}\n.pill.never{background:var(--blue-t);color:var(--blue-d)}\n.pill.dead{background:var(--red-t);color:var(--red)}\n\n/* ==========================================================================\n   dashboard\n   ========================================================================== */\n.dash{max-width:1208px;margin:0 auto;padding:8px 24px 0}\n.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}\n.stat{background:var(--wash);border-radius:20px;padding:18px 20px;min-width:0}\n.stat .k{font:400 11px/1 var(--m);letter-spacing:.12em;text-transform:uppercase;color:var(--ink-3)}\n.stat .v{font:500 26px/1 var(--f);letter-spacing:-.03em;color:var(--ink);margin-top:10px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.stat.am .v{color:var(--blue-d)}\n.up{margin-top:16px;background:var(--wash);border-radius:24px;padding:20px}\n.up .top{display:flex;flex-wrap:wrap;gap:8px 14px;align-items:baseline;justify-content:space-between;margin-bottom:14px}\n.up .top .h{font-size:15px;color:var(--ink);font-weight:500}\n.up .top .h em{font-style:normal;color:var(--ink-3);font-weight:400;font-size:13.5px;margin-left:6px}\n.up .row{display:grid;grid-template-columns:minmax(0,1fr) 180px auto;gap:10px;align-items:center}\n.up input[type=file]{\n  width:100%;min-width:0;font:400 13px var(--m);color:var(--ink-2);padding:0;background:#fff;\n  border-radius:14px;height:48px;line-height:48px;\n}\n.up input[type=file]::file-selector-button{\n  appearance:none;border:0;background:var(--ink);color:#fff;font:500 14px/1 var(--f);\n  padding:0 18px;height:48px;border-radius:14px;cursor:pointer;margin-right:14px;\n}\n.up input[type=file]::file-selector-button:hover{background:#26262c}\n.up select{height:48px;background:#fff}\n#progress{font:400 12.5px/1.5 var(--m);color:var(--ink-2);margin-top:10px;min-height:16px}\n.files{margin-top:16px;background:var(--wash);border-radius:24px;padding:8px;min-width:0}\n.files-in{background:#fff;border-radius:18px;overflow:hidden;min-width:0}\n.files-h{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;padding:16px 18px 12px}\n.files-h .t{font-size:16px;font-weight:500}\n.files-h .t em{font-style:normal;color:var(--ink-3);font-weight:400;margin-left:8px;font-size:14px}\n.filters{display:grid;grid-template-columns:minmax(0,1fr) 170px 160px;gap:8px;padding:0 18px 16px}\n.filters input,.filters select{height:44px;font-size:14px}\n.bulkbar{display:none;gap:12px;align-items:center;justify-content:space-between;padding:10px 18px;background:var(--lemon)}\n.bulkbar.on{display:flex}\n.bulkbar .n{font-size:13px;font-weight:500;color:#6b5600}\n.bulkbar>div{display:flex;gap:6px}\n.tablewrap{overflow-x:auto;border-top:1px solid var(--line-2)}\ntable.files-t{width:100%;min-width:880px;border-collapse:collapse}\ntable.files-t th{text-align:left;padding:11px 14px;font:400 10.5px/1.4 var(--m);letter-spacing:.12em;text-transform:uppercase;color:var(--ink-3);border-bottom:1px solid var(--line);white-space:nowrap;font-weight:400}\ntable.files-t th.cb{width:40px;padding-left:18px}\ntable.files-t td{padding:11px 14px;border-bottom:1px solid var(--line-2);vertical-align:middle;font-size:14px;color:var(--ink-2)}\ntable.files-t tr:last-child td{border-bottom:0}\ntable.files-t tr:hover td{background:#fbfbfa}\n.fn{display:flex;align-items:center;gap:11px;min-width:0}\n.fn .g{width:34px;height:34px;border-radius:10px;background:var(--wash);display:grid;place-items:center;color:var(--blue-d);flex:none}\n.fn .g svg{width:16px;height:16px}\n.fn .meta{min-width:0}\n.fn .n{font-weight:500;color:var(--ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:280px}\n.fn .ct{font:400 11.5px/1.4 var(--m);color:var(--ink-2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:2px}\n.badge{display:inline-block;margin-left:7px;font:400 9.5px/1 var(--m);letter-spacing:.08em;text-transform:uppercase;color:var(--blue-d);background:var(--blue-t);padding:2px 5px;border-radius:5px;vertical-align:1px}\n.rowact{display:flex;gap:4px;flex-wrap:nowrap}\n.mini{\n  height:30px;padding:0 11px;border:0;border-radius:999px;background:var(--wash);color:var(--ink);\n  font:500 12px/1 var(--f);cursor:pointer;white-space:nowrap;transition:background .14s ease,color .14s ease;\n}\n.mini.dng{color:var(--red)}\n.mini:hover{background:var(--wash-3);color:var(--ink)}\n.mini.dng:hover{background:var(--red-t);color:var(--red)}\n.empty{padding:54px 20px;text-align:center}\n.empty svg{width:28px;height:28px;color:var(--ink-3);margin-bottom:12px}\n.empty b{display:block;font-size:16px;font-weight:500;color:var(--ink)}\n.empty p{color:var(--ink-3);font-size:14px;margin-top:5px}\ninput[type=checkbox]{width:16px;height:16px;accent-color:var(--blue);cursor:pointer;vertical-align:middle;border-radius:4px}\n\n.modal{position:fixed;inset:0;z-index:95;display:none;align-items:center;justify-content:center;padding:20px;background:rgba(19,19,22,.34);backdrop-filter:blur(4px)}\n.modal.on{display:flex}\n.modal .card{width:100%;max-width:660px;max-height:86vh;overflow:auto;background:#fff;border-radius:28px;padding:22px;box-shadow:var(--shadow-card);animation:rise .3s cubic-bezier(.16,1,.3,1) both}\n.modal .mh{display:flex;align-items:center;justify-content:space-between;gap:14px;margin-bottom:16px}\n.modal .mh span{font-size:16px;font-weight:500}\n.kv{display:grid;grid-template-columns:1fr 1fr;gap:8px}\n.kv div{background:var(--wash);border-radius:14px;padding:12px 14px;min-width:0}\n.kv .k{font:400 10px/1 var(--m);letter-spacing:.12em;text-transform:uppercase;color:var(--ink-3)}\n.kv .v{font-size:13.5px;color:var(--ink);margin-top:5px;word-break:break-all}\n.kv .wide{grid-column:1/-1}\n\n/* ==========================================================================\n   status + preview\n   ========================================================================== */\n.status{min-height:calc(100vh - 260px);display:grid;place-items:center;padding:60px 24px 80px;text-align:center}\n.status .box{max-width:560px;width:100%}\n.status .code{font:400 12px/1 var(--m);letter-spacing:.2em;text-transform:uppercase;color:var(--blue-d);margin-bottom:16px}\n.status h1{font-size:clamp(32px,5vw,48px);font-weight:500;letter-spacing:-.04em}\n.status p{margin-top:16px;font-size:17px;color:var(--text);max-width:44ch;margin-left:auto;margin-right:auto}\n.status .a{margin-top:28px;display:flex;justify-content:center;gap:10px;flex-wrap:wrap}\n.status shell-sprite{--sprite-size:92px;display:block;margin:0 auto 22px}\n\n.pv{max-width:980px;margin:0 auto;padding:16px 24px 0}\n.pv-card{background:var(--wash);border-radius:28px;padding:8px}\n.pv-in{background:#fff;border-radius:22px;overflow:hidden}\n.pv-h{display:flex;flex-wrap:wrap;align-items:center;gap:14px;padding:16px 18px}\n.pv-h .g{width:40px;height:40px;border-radius:12px;background:var(--wash);display:grid;place-items:center;color:var(--blue-d);flex:none}\n.pv-h .g svg{width:19px;height:19px}\n.pv-h .meta{min-width:0;flex:1}\n.pv-h .n{font-size:16px;font-weight:500;color:var(--ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.pv-h .s{font:400 12px/1.4 var(--m);color:var(--ink-3);margin-top:3px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.pv-h .s b{color:var(--blue-d);font-weight:400}\n.pv-h .acts{gap:6px}\n.pv-b{padding:18px;display:grid;place-items:center;min-height:240px;background:var(--wash);border-radius:18px;margin:0 8px 8px}\n.pv-b img,.pv-b video{max-width:100%;max-height:70vh;display:block;border-radius:12px}\n.pv-b audio{width:100%;max-width:520px}\n.pv-b iframe{width:100%;height:72vh;border:0;border-radius:12px;background:#fff}\n.pv-b pre{max-height:68vh;width:100%;overflow:auto;white-space:pre-wrap;word-break:break-word;background:#fff}\n.pv-f{display:flex;gap:8px;padding:8px 8px 4px}\n.pv-f input{flex:1;background:var(--wash)}\n.nopv{display:grid;place-items:center;gap:10px;text-align:center;color:var(--ink-3);font-size:14.5px;padding:30px 0}\n.nopv svg{width:26px;height:26px}\n.pv-foot{max-width:980px;margin:18px auto 0;padding:0 24px;font-size:14px;color:var(--ink-3)}\n.pv-foot a{color:var(--blue-d);border-bottom:1px solid var(--blue-t)}\n\n/* ==========================================================================\n   responsive\n   ========================================================================== */\n@media (max-width:1080px){\n  .sec-head{grid-template-columns:1fr;gap:22px}\n  .sec-head p{max-width:56ch}\n  .faq{grid-template-columns:1fr;gap:32px}\n  .faq-side shell-sprite{--sprite-size:88px;margin-top:26px}\n  .foot-in{grid-template-columns:1.4fr repeat(3,1fr)}\n  .steps{grid-template-columns:1fr 1fr}\n  .req,.ep-cols{grid-template-columns:minmax(0,1fr)}\n}\n@media (max-width:980px){\n  .life-grid{grid-template-columns:1fr}\n  .signin{grid-template-columns:1fr}\n  .moments{grid-template-columns:1fr}\n  .stats{grid-template-columns:1fr 1fr}\n  .stage{padding:44px 20px 56px;border-radius:24px}\n}\n@media (max-width:860px){\n  .bar{padding:14px 16px}\n  .bar>nav a:not(.cta){display:none}\n  .bar>nav .dashbar-actions{display:none}\n  details.menu{display:block}\n  .bar nav{margin-left:auto}\n  .hero{padding:52px 16px 0}\n  .hero h1{font-size:clamp(42px,8.6vw,64px);letter-spacing:-.045em}\n  .stage-wrap{padding:0 12px;margin-top:40px}\n  .stage{padding:36px 12px 44px;border-radius:22px}\n  .win-body{padding:12px}\n  .win-note{display:none}\n  .dropzone{grid-template-columns:auto minmax(0,1fr);gap:14px;padding:22px 18px;border-radius:16px}\n  .dz-icon{width:44px;height:44px;border-radius:14px}\n  .dz-icon svg{width:20px;height:20px}\n  .dz-say b{font-size:17px}\n  .dz-say em{font-size:13px}\n  .dz-go{grid-column:1/-1;justify-self:start}\n  .facts span{font-size:12px;padding:5px 10px}\n  .sec{margin-top:84px;padding:0 16px}\n  .rail{margin-top:32px;padding:0 16px;gap:12px 22px}\n  .rail>p{font-size:14px}\n  .rail ul{gap:10px 18px}\n  .rail li{font-size:13px}\n  .statement,.mask-sec{margin-top:84px;padding:0 16px}\n  .close{margin-top:84px;border-radius:24px;padding:56px 18px 80px;min-height:420px}\n  footer{margin-top:84px}\n  .foot-in{grid-template-columns:1fr 1fr;gap:24px;padding:32px 16px 20px}\n  .foot-brand{grid-column:1/-1}\n  .foot-fine{padding:0 16px 24px}\n  .doc,.dash,.pv{padding-left:16px;padding-right:16px}\n  .qv,.qs .a{padding-right:26px}\n  .qs summary{padding:16px 14px 16px 22px;font-size:17px}\n  .qs .a{padding:0 22px 22px}\n  .card{padding:22px;border-radius:24px}\n  .moment{padding:24px 18px 18px}\n  .fig{min-height:0;margin-top:16px}\n  .life{grid-template-columns:56px minmax(0,1fr);gap:10px;padding:10px 12px}\n  .locked .big b{font-size:54px}\n  .steps{gap:12px}\n  .step{padding:18px 18px 26px}\n  .mask-word{margin-top:18px}\n}\n@media (max-width:640px){\n  .hero h1{font-size:clamp(38px,10.4vw,52px)}\n  h1 shell-sprite{--sprite-size:max(.78em,40px)}\n  .lede{font-size:16.5px}\n  .actions{width:100%}\n  .actions .btn{flex:1 1 auto;justify-content:center}\n  .avail{font-size:13px;padding:8px 12px}\n  .avail .wide-only{display:none}\n  .peek{gap:6px;right:2%}\n  .peek shell-sprite{--sprite-size:30px}\n  .stage{padding:30px 8px 40px}\n  .win{border-radius:14px}\n  .win-bar{height:34px;padding:0 10px;gap:8px}\n  .lights i{width:10px;height:10px}\n  .lights{gap:6px}\n  .win-title{font-size:11.5px}\n  .dropzone{grid-template-columns:1fr;text-align:left;gap:12px}\n  .dz-icon{display:none}\n  .q,.slip{grid-template-columns:minmax(0,1fr)}\n  .q .sub{flex-wrap:wrap}\n  .slip .acts{justify-content:flex-start}\n  pre{font-size:11.5px;line-height:1.7;padding:14px}\n  .tabs{padding:6px}\n  .tab{font-size:12px;padding:8px 11px}\n  .pane{padding:14px}\n  .steps{grid-template-columns:1fr}\n  .stats{grid-template-columns:1fr 1fr;gap:8px}\n  .stat{padding:14px}\n  .stat .v{font-size:21px}\n  .up{padding:14px}\n  .up .row{grid-template-columns:1fr}\n  .filters{grid-template-columns:1fr;padding:0 12px 12px}\n  .files-h{padding:14px 12px 10px}\n  .stat .k{font-size:10px}\n  .kv{grid-template-columns:1fr}\n  .doc-h{padding-top:32px}\n  .doc-h p{font-size:16px}\n  .ep{margin-top:12px;padding:6px}\n  .ep-b{padding:0 14px 14px}\n  .ep-h{padding:12px 14px;gap:9px}\n  .ep-h .tag{margin-left:0;width:100%}\n  .mask-facts{flex-direction:column;align-items:flex-start;display:inline-flex;text-align:left;gap:8px}\n  .signin .copy,.form-card{padding:22px;border-radius:24px}\n  .close h2{font-size:32px}\n  .toast{font-size:13px;padding:10px 15px}\n}\n@media (max-width:560px){\n  /* dashboard header: keep brand + menu only, move actions into the sheet */\n  .dashbar-actions{display:none}\n}\n@media (max-width:400px){\n  .bar{gap:8px;padding:12px 14px}\n  .brand{font-size:14.5px;gap:7px;min-width:0;overflow:hidden;text-overflow:ellipsis}\n  .brand .mk{width:24px;height:24px}\n  .bar>nav{gap:0;min-width:0}\n  .bar>nav a.cta{padding:7px 11px;font-size:13px;margin-left:0}\n  details.menu{margin-left:2px}\n  details.menu>summary{width:38px;height:38px}\n  .hero{padding:40px 14px 0}\n  .facts{display:grid;grid-template-columns:1fr 1fr;gap:6px}\n  .facts span{justify-content:center;min-width:0;overflow:hidden;text-overflow:ellipsis}\n  .qs summary{font-size:16px;padding:14px 12px 14px 18px;gap:10px}\n  .qs .a{padding:0 18px 18px}\n  .qs .plus{width:30px;height:30px}\n  .readout{font-size:12.5px}\n  .life{grid-template-columns:40px minmax(0,1fr) 64px;column-gap:8px;padding:6px 10px}\n  .life .d{font-size:10.5px}\n  .locked .big b{font-size:44px}\n  .mask-facts{font-size:13.5px}\n  .close h2{font-size:28px}\n  .close{padding:48px 16px 72px}\n  .status shell-sprite{--sprite-size:76px}\n  .pv-h .acts{width:100%}\n  .pv-f{flex-wrap:wrap}\n  .pv-f .btn{flex:1}\n  .steps{grid-template-columns:1fr}\n  .stat .v{font-size:19px}\n}\n\n@media (prefers-reduced-motion:reduce){\n  html{scroll-behavior:auto}\n  *,*::before,*::after{animation-duration:.001ms!important;animation-iteration-count:1!important;transition-duration:.001ms!important}\n}\n";

const HEAD = FONTS + FAVICON + "<style>" + JK_STYLE + "</style>";

/* ---------- brand mark ---------- */
const BRAND_MARK =
  '<span class="mk" aria-hidden="true">' +
  '<svg viewBox="0 0 32 32" width="28" height="28">' +
  '<rect width="32" height="32" rx="7" fill="#2f7bf2"/>' +
  '<rect x="11" y="5" width="10" height="3" fill="#fff" opacity=".5"/>' +
  '<rect x="8" y="8" width="16" height="16" rx="2" fill="#fff"/>' +
  '<rect x="12" y="13" width="3" height="5" fill="#2f7bf2"/>' +
  '<rect x="18" y="13" width="3" height="5" fill="#2f7bf2"/>' +
  "</svg></span>";

/* ---------- pixel characters ---------- */
/* Each species is a 20 × 20 grid: one flat fill, square steps, two tall eyes. */
const SPECIES = {
  can: {
    ink: "#2f7bf2",
    body: [
      [7, 2, 6, 1],
      [6, 3, 8, 1],
      [5, 4, 10, 2],
      [4, 6, 12, 9],
      [5, 15, 10, 2],
      [7, 17, 6, 1],
    ],
    eyes: [[7, 8], [11, 8]],
  },
  folder: {
    ink: "#894ef0",
    body: [
      [4, 3, 5, 1],
      [4, 4, 5, 1],
      [3, 5, 14, 2],
      [3, 7, 14, 9],
      [4, 16, 12, 1],
    ],
    eyes: [[7, 9], [11, 9]],
  },
  stack: {
    ink: "#fb7c01",
    body: [
      [4, 4, 12, 3],
      [3, 7, 14, 4],
      [5, 11, 10, 4],
      [6, 15, 3, 1],
      [11, 15, 3, 1],
    ],
    eyes: [[7, 8], [11, 8]],
  },
  dome: {
    ink: "#10a760",
    body: [
      [9, 1, 2, 2],
      [6, 3, 8, 2],
      [3, 5, 14, 3],
      [2, 8, 16, 5],
      [3, 13, 14, 2],
      [5, 15, 10, 1],
    ],
    eyes: [[7, 8], [11, 8]],
  },
};

function spriteRects(cells, y, h) {
  let out = "";
  for (const cell of cells) {
    out +=
      '<rect x="' + cell[0] + '" y="' + (y || cell[1]) + '" width="' +
      cell[2] + '" height="' + (h || cell[3]) + '"/>';
  }
  return out;
}

function sprite(species, label, size, extra) {
  const def = SPECIES[species] || SPECIES.can;
  let body = "";
  for (const cell of def.body) {
    body +=
      '<rect x="' + cell[0] + '" y="' + cell[1] + '" width="' + cell[2] +
      '" height="' + cell[3] + '"/>';
  }
  let eyes = "";
  for (const eye of def.eyes) {
    eyes += '<rect x="' + eye[0] + '" y="' + eye[1] + '" width="2" height="3" fill="#fff"/>';
  }
  return (
    '<shell-sprite species="' + species + '" label="' + label + '"' +
    (size ? ' style="--sprite-size:' + size + ";--sprite-ink:" + def.ink + '"' : ' style="--sprite-ink:' + def.ink + '"') +
    (extra || "") + ">" +
    '<svg viewBox="0 0 20 20" shape-rendering="crispEdges" aria-hidden="true">' +
    '<g data-body fill="currentColor">' + body +
    '<g data-gaze><g data-eyes>' + eyes + "</g></g>" +
    "</g></svg></shell-sprite>"
  );
}

/* ---------- pixel scenery ---------- */
/* Coarse stepped landscapes drawn as rects so they stay sharp at any width. */
function sceneSky() {
  const sky = "#29a9f2";
  const hi = "#5ec2f7";
  const lo = "#1f93d8";
  const lime = "#8ed24a";
  const limeDark = "#68b42f";
  const grass = "#5aa32c";

  return (
    '<svg class="sky" viewBox="0 0 1200 700" preserveAspectRatio="xMidYMax slice" aria-hidden="true" shape-rendering="crispEdges">' +
    '<rect width="1200" height="700" fill="' + sky + '"/>' +
    '<rect y="0" width="1200" height="300" fill="' + hi + '"/>' +
    '<rect y="0" width="1200" height="170" fill="#79d0f9"/>' +
    '<rect x="0" y="586" width="1200" height="114" fill="' + lime + '"/>' +
    '<rect x="0" y="586" width="1200" height="12" fill="#a9de6d"/>' +
    '<rect x="0" y="636" width="1200" height="64" fill="' + grass + '"/>' +
    '<rect x="150" y="614" width="320" height="22" fill="' + limeDark + '"/>' +
    '<rect x="700" y="622" width="380" height="18" fill="' + limeDark + '"/>' +
    '<rect x="40" y="660" width="140" height="14" fill="#4a8f22"/>' +
    '<rect x="900" y="664" width="200" height="12" fill="#4a8f22"/>' +
    '<rect y="696" width="1200" height="4" fill="' + lo + '"/>' +
    "</svg>"
  );
}

function sceneCoast() {
  const cream = "#fdf4e0";
  const creamShade = "#e6d8b8";
  return (
    '<svg class="coast" viewBox="0 0 1200 560" preserveAspectRatio="xMidYMid slice" aria-hidden="true" shape-rendering="crispEdges">' +
    '<rect width="1200" height="560" fill="#5ec2f7"/>' +
    '<rect y="0" width="1200" height="200" fill="#7fd0f9"/>' +
    '<rect y="0" width="1200" height="110" fill="#9ddcfb"/>' +
    '<rect y="250" width="1200" height="130" fill="#2ea0e2"/>' +
    '<rect y="380" width="1200" height="120" fill="#1a8fd1"/>' +
    '<rect y="500" width="1200" height="60" fill="#1279b4"/>' +
    '<rect x="60" y="440" width="220" height="10" fill="#59c3f0"/>' +
    '<rect x="420" y="470" width="300" height="10" fill="#59c3f0"/>' +
    '<rect x="860" y="430" width="260" height="10" fill="#59c3f0"/>' +
    '<rect x="200" y="520" width="180" height="8" fill="#4fb8e8"/>' +
    '<rect x="700" y="538" width="240" height="8" fill="#4fb8e8"/>' +
    '<rect x="160" y="330" width="10" height="52" fill="' + cream + '"/>' +
    '<rect x="170" y="292" width="6" height="40" fill="' + cream + '"/>' +
    '<rect x="176" y="330" width="64" height="52" fill="' + cream + '"/>' +
    '<rect x="176" y="382" width="80" height="12" fill="' + creamShade + '"/>' +
    '<rect x="980" y="350" width="8" height="44" fill="' + cream + '"/>' +
    '<rect x="988" y="318" width="5" height="34" fill="' + cream + '"/>' +
    '<rect x="993" y="350" width="52" height="44" fill="' + cream + '"/>' +
    '<rect x="993" y="390" width="64" height="10" fill="' + creamShade + '"/>' +
    "</svg>"
  );
}

/* Masked "7d" filled with a meadow. Glyphs are drawn as pixel cells rather than
   text so they cannot be mis-shaped by font loading, and the fill stays a single
   strong blue so no stroke disappears against the white page. */
const TERM_GLYPHS = {
  "7": [
    "11111111",
    "11111111",
    "00000011",
    "00000110",
    "00001100",
    "00001100",
    "00011000",
    "00011000",
    "00011000",
  ],
  d: [
    "0000011",
    "0000011",
    "0000011",
    "0111111",
    "1100011",
    "1100011",
    "1100011",
    "1111111",
    "0111110",
  ],
};

function maskedTerm() {
  const cell = 36;
  const y0 = 2;
  let cells = "";
  let cursor = 168;
  for (const key of ["7", "d"]) {
    const rows = TERM_GLYPHS[key];
    rows.forEach((row, ry) => {
      let runStart = -1;
      for (let rx = 0; rx <= row.length; rx++) {
        const on = row[rx] === "1";
        if (on && runStart < 0) runStart = rx;
        if (!on && runStart >= 0) {
          cells +=
            '<rect x="' + (cursor + runStart * cell) + '" y="' + (y0 + ry * cell) +
            '" width="' + (rx - runStart) * cell + '" height="' + cell + '"/>';
          runStart = -1;
        }
      }
    });
    cursor += 8 * cell + 40;
  }

  return (
    '<svg class="mask-word" viewBox="0 0 860 330" role="img" aria-label="Seven days, fixed">' +
    '<defs><mask id="termMask" maskUnits="userSpaceOnUse" x="0" y="0" width="860" height="330">' +
    '<rect width="860" height="330" fill="#000"/><g fill="#fff">' + cells + "</g></mask></defs>" +
    '<g mask="url(#termMask)" shape-rendering="crispEdges">' +
    '<rect width="860" height="196" fill="#29a9f2"/>' +
    '<rect y="196" width="860" height="26" fill="#a9de6d"/>' +
    '<rect y="222" width="860" height="108" fill="#68b42f"/>' +
    "</g></svg>"
  );
}

/* ---------- icons ---------- */
const ICONS = {
  arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  down: '<path d="M12 4v12m0 0 4-4m-4 4-4-4M4 20h16"/>',
  up: '<path d="M12 20V8m0 0 4 4M12 8 8 12M4 4h16"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h8"/>',
  x: '<path d="M6 6l12 12M18 6 6 18"/>',
  out: '<path d="M14 4h6v6m0-6L10 14M18 14v5H5V5h5"/>',
  lock: '<rect x="4" y="10" width="16" height="11" rx="2.5"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
  check: '<path d="M4 12.5l5 5L20 6.5"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 3h4v4"/>',
  clock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
  cloud: '<path d="M7 18h10a4 4 0 0 0 .6-8 6 6 0 0 0-11.5 1.5A3.5 3.5 0 0 0 7 18z"/>',
  search: '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/>',
  eye: '<path d="M2 12s3.5-6.5 10-6.5S22 12 22 12s-3.5 6.5-10 6.5S2 12 2 12z"/><circle cx="12" cy="12" r="2.6"/>',
  bolt: '<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>',
  files: '<path d="M4 8l8-4 8 4v8l-8 4-8-4z"/><path d="M4 8l8 4 8-4M12 12v8"/>',
};

function icon(name, size) {
  return (
    '<svg viewBox="0 0 24 24" width="' + (size || 16) + '" height="' + (size || 16) +
    '" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    (ICONS[name] || "") + "</svg>"
  );
}

/* ---------- chrome ---------- */
const NAV = [
  ["/#drop", "drop"],
  ["/#expiry", "term"],
  ["/#api", "api"],
  ["/docs", "docs"],
  ["/#patch", "sign in"],
];

function siteHeader(active) {
  let links = "";
  for (const item of NAV) {
    const on = active === item[1] ? " class=\"on\"" : "";
    links += '<a href="' + item[0] + '"' + on + ">" + item[1] + "</a>";
  }
  return (
    '<header class="bar"><a class="brand" href="/">' + BRAND_MARK + "content delivery</a>" +
    '<nav aria-label="main">' + links +
    '<a class="cta" href="/dashboard">dashboard</a></nav>' +
    '<details class="menu"><summary><span class="vh">menu</span><span class="br" aria-hidden="true"><span class="burger"><i></i><i></i><i></i></span></span></summary>' +
    '<nav aria-label="every page">' +
    '<a href="/#drop">drop</a><a href="/#expiry">term</a><a href="/#api">api</a>' +
    '<a href="/docs">docs</a><a href="/#patch">sign in</a>' +
    '<a class="cta" href="/dashboard">dashboard</a>' +
    "</nav></details></header>"
  );
}

const SITE_HEADER = siteHeader("");

function siteFooter() {
  return (
    '<footer><div class="foot-in">' +
    '<div class="foot-brand"><a class="brand" href="/">' + BRAND_MARK + "content delivery</a>" +
    "<p>A file store and a public drop box in one Cloudflare Worker, backed by R2.</p>" +
    '<a class="foot-mail" href="/docs">read the API reference</a></div>' +
    "<div><h2>send</h2>" +
    '<a class="fl" href="/#drop">public drop</a>' +
    '<a class="fl" href="/#expiry">the seven-day term</a>' +
    '<a class="fl" href="/#api">endpoints</a></div>' +
    "<div><h2>use</h2>" +
    '<a class="fl" href="/docs">api docs</a>' +
    '<a class="fl" href="/dashboard">dashboard</a>' +
    '<a class="fl" href="/api/health">health</a></div>' +
    "<div><h2>build</h2>" +
    '<a class="fl" href="https://github.com/truepushkar/R2-storage" rel="noopener">source on github</a>' +
    '<a class="fl" href="/#patch">sign in with a key</a>' +
    '<a class="fl" href="/docs#lifetimes">lifetime values</a></div>' +
    "</div>" +
    '<div class="foot-fine"><span>Content Delivery v' + VERSION + " &middot; Cloudflare Workers &amp; R2</span>" +
    '<span class="sp">public drops expire after 7 days, always</span></div>' +
    "</footer>"
  );
}

const SITE_FOOTER = siteFooter();

function htmlPage(body, status = 200) {
  return new Response(body, {
    status,
    headers: {
      ...SECURITY_HEADERS,
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}


/* ============================================================
   PUBLIC SITE
   ============================================================ */

function momentCards() {
  return (
    '<div class="moments">' +

    '<article class="moment"><h3>Stream the body, not a form</h3>' +
    "<p>Raw <code>PUT</code> pipes straight into R2. The multipart form exists for browsers, not because the API needs it.</p>" +
    '<figure class="fig hang" aria-label="Streaming request preview">' +
    '<div class="cap">request · stream in</div>' +
    '<div class="tiny">PUT /public/upload?filename=clip.mp4</div>' +
    '<div class="track"><i></i><u></u></div>' +
    '<div class="seeks"><span>0 MB</span><span>100 MB cap</span></div>' +
    "</figure></article>" +

    '<article class="moment"><h3>Paste, drop, or pick</h3>' +
    "<p>Three ways in, one result. The link lands in this browser only; nothing is stored on the server about who sent it.</p>" +
    '<figure class="fig hang" aria-label="Paste target preview">' +
    '<div class="paste"><b>Drop files here</b><span>or paste from the clipboard</span>' +
    "<kbd>⌘ V</kbd></div>" +
    '<div class="tiny">the link appears right here</div>' +
    "</figure></article>" +

    '<article class="moment"><h3>Range requests just work</h3>' +
    "<p>A video seeks and a download resumes because the Worker passes <code>Range</code> through and returns <code>206</code>.</p>" +
    '<figure class="fig hang" aria-label="Range response preview">' +
    '<div class="cap">response · 206</div>' +
    '<div class="bytes"><span>0–1023</span><span class="on">partial</span><span>bytes</span></div>' +
    '<div class="tiny">content-range: bytes 0-1023/184320000</div>' +
    '<div class="tiny">accept-ranges: bytes</div>' +
    "</figure></article>" +

    '<article class="moment"><h3>Clean up a thousand at a time</h3>' +
    "<p>Expiry is a feature, not a warning. The cron sweep clears what passed; the dashboard can also delete in bulk.</p>" +
    '<figure class="fig hang" aria-label="Bulk delete preview">' +
    '<div class="brow on"><i></i><b>clip.mp4</b><span>176 MB</span></div>' +
    '<div class="brow on"><i></i><b>board-deck.pdf</b><span>4.2 MB</span></div>' +
    '<div class="brow"><i></i><b>old-shot.png</b><span>812 KB</span></div>' +
    '<div class="bulkbar"><em>2 selected</em><span>delete selected</span></div>' +
    "</figure></article>" +

    "</div>"
  );
}

const FAQS = [
  [
    "Does the public drop need an account?",
    "No. <code>/public/upload</code> is open, capped at 100 MB per file, and always expires in seven days. There is no sign-up and no key to paste.",
  ],
  [
    "Why seven days, and can I change it?",
    "The public term is fixed by the Worker so nobody has to clean up. If you want a different lifetime, use the private API with your key &mdash; it accepts <code>1h</code> through <code>90d</code>, or <code>never</code>.",
  ],
  [
    "What happens to a link after it expires?",
    "A download past its date deletes the object on the spot and returns <code>410</code>. The scheduled sweep clears anything else that has passed.",
  ],
  [
    "Can I host this myself?",
    "Yes. It is one Worker file with no build step. Create an R2 bucket, set <code>API_KEY</code> with <code>wrangler secret put</code>, and deploy.",
  ],
  [
    "Is the dashboard required?",
    "No. Every action in it is a plain HTTP request. The dashboard is a convenience for listing, searching and deleting.",
  ],
  [
    "What does it cost to run?",
    "Whatever Cloudflare charges for Workers requests and R2 storage. There is no egress fee from R2 and no subscription here.",
  ],
];

function faqBlock() {
  return (
    '<div class="qs">' +
    FAQS.map(
      (item) =>
        "<details><summary>" + item[0] +
        '<span class="plus" aria-hidden="true"></span></summary>' +
        '<div class="a">' + item[1] + "</div></details>"
    ).join("") +
    "</div>"
  );
}

function publicPage() {
  return htmlPage(
    `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>content delivery &mdash; send a file, get a link</title>
<meta name="description" content="Drop a file, get a link. Files are stored on Cloudflare R2 and delete themselves after seven days.">
<meta name="theme-color" content="#ffffff">
${HEAD}
</head>
<body class="is-home">
<a class="skip" href="#main">Skip to content</a>
${siteHeader("drop")}
<main id="main">

<section class="hero">
  <a class="avail" href="#drop">
    <b><span class="dot"></span>edge</b><i></i>
    <span>cloudflare r2<i></i><em>100 MB</em>per file<i></i><em>7 days</em>always</span>
  </a>
  <h1>send a file. ${sprite("can", "Say hello to the delivery bot")} get a link.</h1>
  <p class="lede">Anyone with the link can open it in a browser or pull the bytes down. Seven days later it is deleted, and nobody has to clean up.</p>
  <div class="actions">
    <a class="btn dark" href="#drop">drop a file <span class="ar">${icon("down", 17)}</span></a>
    <a class="btn" href="/docs">read the api</a>
  </div>
  <p class="hint">no account, no key, no library &mdash; just a <span class="mono">PUT</span></p>
</section>

<div class="stage-wrap">
  <div class="stage">
    ${sceneSky()}
    <div class="stage-in">
      <div class="win-wrap">
        <div class="peek" data-crew>
          ${sprite("dome", "Greet the green dome bot", "clamp(34px,3.7vw,48px)")}
          ${sprite("stack", "Greet the orange stack bot", "clamp(34px,3.7vw,48px)")}
          ${sprite("folder", "Greet the violet folder bot", "clamp(34px,3.7vw,48px)")}
        </div>
        <div class="win">
        <div class="win-bar">
          <span class="lights" aria-hidden="true"><i></i><i></i><i></i></span>
          <span class="win-title">public drop</span>
          <span class="win-note">POST /public/upload &middot; fixed 7d</span>
        </div>
        <div class="win-body">
          <div class="dropzone" id="drop-target">
            <input id="file-input" type="file" multiple aria-label="Choose files to upload">
            <span class="dz-icon" aria-hidden="true">${icon("up", 24)}</span>
            <div class="dz-say">
              <b>Drop files here</b>
              <em>or paste from the clipboard &mdash; the link appears right here</em>
            </div>
            <button class="btn dark dz-go" type="button" id="pick-button">choose files</button>
          </div>
          <div class="facts">
            <span>${icon("lock", 13)}<b>7 days</b> fixed</span>
            <span><b>100 MB</b> per file</span>
            <span><b>any</b> file type</span>
            <span><b>no</b> account needed</span>
          </div>
          <div id="queue" class="queue" aria-live="polite"></div>
          <div id="links-panel" class="links-panel" hidden>
            <div class="links-head">
              <div><b>Your links</b><em>kept in this browser only</em></div>
              <button id="clear-links" class="btn sm" type="button">clear all</button>
            </div>
            <div id="links"></div>
          </div>
        </div>
        </div>
      </div>
    </div>
  </div>
</div>

<div class="rail">
  <p>the whole surface</p>
  <ul>
    <li><span class="v put">PUT</span>/public/upload</li>
    <li><span class="v get">GET</span>/f/:id</li>
    <li><span class="v put">PUT</span>/api/upload</li>
    <li><span class="v get">GET</span>/api/files</li>
    <li><span class="v del">DEL</span>/api/files</li>
  </ul>
</div>

<section class="statement" aria-labelledby="say">
  <h2 class="vh" id="say">What this is</h2>
  <p>One Worker, one bucket, one URL between you and the bytes. ${
    '<svg class="stk clk" viewBox="0 0 40 40" width="1em" height="1em" aria-hidden="true" shape-rendering="crispEdges"><g fill="#131316"><rect x="2" y="6" width="36" height="22"/><rect x="6" y="10" width="28" height="14" fill="#e2f3ff"/><rect x="16" y="30" width="8" height="4"/><rect x="8" y="34" width="24" height="4"/></g></svg>'
  } No SDK, no client library, no account system \u2014 ${
    '<svg class="stk cld" viewBox="0 0 44 40" width="1.1em" height="1em" aria-hidden="true" shape-rendering="crispEdges"><g fill="#5ec2f7"><rect x="14" y="6" width="16" height="4"/><rect x="8" y="10" width="28" height="6"/><rect x="2" y="16" width="40" height="8"/><rect x="6" y="24" width="32" height="6"/></g><g fill="#3aa8e8"><rect x="6" y="30" width="32" height="4"/></g></svg>'
  } and the same deployment is both a private API and an anonymous drop box.</p>
</section>

<section class="sec" id="expiry" aria-labelledby="term-h">
  <div class="sec-head">
    <div>
      <span class="eyebrow">the public term</span>
      <h2 id="term-h">Public drops have one term, and it is seven days.</h2>
    </div>
    <p>It is not a setting. There is no control for it, in the page or in the API: the Worker assigns the term and sweeps whatever has passed. The private API is where you choose.</p>
  </div>

  <div class="mask-sec" style="margin:44px auto 0;padding:0">
    ${maskedTerm()}
    <div class="mask-facts">
      <span>fixed for /public/upload</span>
      <span>nobody can extend it from the browser</span>
      <span>nothing is kept past it</span>
    </div>
  </div>
</section>

<section class="sec" id="lifetimes" aria-labelledby="life-h">
  <div class="sec-head">
    <div>
      <span class="eyebrow">with a key</span>
      <h2 id="life-h">With a key, you pick the lifetime.</h2>
    </div>
    <p>The private API takes any of these at upload. A scheduled sweep clears what has expired, and a download past its date deletes the object on the spot.</p>
  </div>

  <div class="life-grid">
    <div class="card locked">
      <div class="big"><b>7d</b><span>fixed term for<br><code style="font-family:var(--m);font-size:12px;color:var(--ink-2)">/public/upload</code></span></div>
      <span class="lock-tag">${icon("lock", 13)} locked</span>
      <p class="note">Nobody can extend it from the browser, and nothing is kept past it. Every file uploaded through the public drop is deleted after seven days.</p>
      <a class="btn ghost sm" href="/#drop" style="align-self:flex-start">back to the drop</a>
    </div>

    <div class="card">
      <h3 style="font-size:19px">Available with your key</h3>
      <p class="sub" style="margin-top:5px;font-size:14px">Pick a lifetime to see when an upload would be deleted.</p>
      <div class="sched life-list" id="sched" role="group" aria-label="Lifetimes available to the private API"></div>
      <div class="readout"><span>Upload now &rarr; deletes <b id="ro-date">&mdash;</b></span><span class="sep"></span><span id="ro-note">&nbsp;</span></div>
    </div>
  </div>
</section>

<section class="sec" aria-labelledby="mom-h">
  <div class="sec-head">
    <div>
      <span class="eyebrow">what the endpoints do</span>
      <h2 id="mom-h">Four behaviours worth knowing before you paste a command.</h2>
    </div>
    <p>These are the parts of the system people ask about after the first upload: how the body travels, how a link comes back, how a seek works, and how things get deleted.</p>
  </div>
  ${momentCards()}
</section>

<section class="sec" id="api" aria-labelledby="api-h">
  <div class="sec-head">
    <div>
      <span class="eyebrow">one http call</span>
      <h2 id="api-h">No client library. Every action is a plain request.</h2>
    </div>
    <p>The dashboard is a convenience. Anything in it you can send from a terminal, a script, or anything that speaks HTTP. Range requests work, so video seeks and downloads resume.</p>
  </div>

  <div class="api-shell">
    <div class="api">
      <div class="tabs" role="tablist" id="tabs" aria-label="Endpoints"></div>
      <div class="pane" id="pane"></div>
    </div>
  </div>
</section>

<section class="sec" aria-labelledby="how-h">
  <div class="sec-head">
    <div>
      <span class="eyebrow">from download to a link</span>
      <h2 id="how-h">The whole setup is four steps.</h2>
    </div>
    <p>No bundle, no framework, no separate asset host. The Worker serves every page you are reading.</p>
  </div>
  <ol class="steps">
    <li class="step"><span class="n">01</span><h3>Create the bucket</h3><p>One R2 bucket, bound to the Worker as <code>BUCKET</code>.</p></li>
    <li class="step"><span class="n">02</span><h3>Set the key</h3><p>Generate a secret and store it with <code>wrangler secret put API_KEY</code>.</p></li>
    <li class="step"><span class="n">03</span><h3>Deploy</h3><p>Push the single Worker file and the cron trigger for the sweep.</p></li>
    <li class="step"><span class="n">04</span><h3>Send something</h3><p>Open the drop, or <code>curl -X PUT</code> with your key and a lifetime.</p></li>
  </ol>
</section>

<section class="sec" id="patch" aria-labelledby="patch-h" style="margin-top:150px">
  <div class="sec-head">
    <div>
      <span class="eyebrow">owner sign-in</span>
      <h2 id="patch-h">Your API key opens everything behind the drop.</h2>
    </div>
    <p>It is the only credential in the system. The dashboard lists every file, totals the storage, and can delete a thousand at a time.</p>
  </div>

  <div class="signin">
    <div class="copy">
      <h3>Behind the key</h3>
      <p>Everything the dashboard does is a request you could send yourself. It just saves you typing.</p>
      <ul>
        <li>every file, searchable by name, type and size</li>
        <li>storage totals, count and expired objects</li>
        <li>bulk delete, up to 1000 per call</li>
        <li>per-file metadata: etag, expiry, download url</li>
      </ul>
    </div>
    <div class="form-card">
      <h3>Sign in</h3>
      <p class="help">Paste the key you set with <code>wrangler secret put API_KEY</code>.</p>
      <form id="login" novalidate action="/auth/login" method="post">
        <div class="fld">
          <label for="key">API key</label>
          <div class="inp">
            <input id="key" type="password" autocomplete="current-password" placeholder="paste your key">
            <button id="reveal" class="ib" type="button" aria-label="Show key">${icon("eye", 17)}</button>
          </div>
        </div>
        <div class="err" id="login-err" role="alert"></div>
        <button class="btn dark" type="submit" style="width:100%;margin-top:16px" id="login-btn"><span id="login-label">sign in</span></button>
      </form>
    </div>
  </div>
</section>

<section class="sec" aria-label="Questions">
  <div class="faq">
    <div class="faq-side">
      <span class="eyebrow">questions</span>
      <h2>Things people ask after the first upload.</h2>
      <p>If yours is not here, the API reference covers every endpoint and every lifetime value.</p>
      ${sprite("folder", "Ask the violet folder bot a question", "112px")}
    </div>
    ${faqBlock()}
  </div>
</section>

<div class="close">
  ${sceneCoast()}
  <div class="close-in">
    <h2>Send the file. Forget the cleanup.</h2>
    <p>Seven days from now it is gone, and nobody has to remember to delete it.</p>
    <div class="actions">
      <a class="btn dark" href="#drop">drop a file ${icon("arrow", 17)}</a>
      <a class="btn light" href="/docs">read the api</a>
    </div>
    <p class="sub">100 MB per file &middot; 7-day term &middot; no account</p>
  </div>
</div>

</main>
${siteFooter()}
<div class="toast" id="toast" role="status"></div>
<script>// Character motion for content delivery. Load once; registers the custom element.
(() => {
  if (customElements.get("shell-sprite")) return;

  const reactions = {
    can: ["scale(1)", "scale(1.16,.78)", "translateY(-15%) scale(.9,1.12)", "translateY(-4%) scale(1.02,.96)", "scale(1)"],
    folder: ["rotate(0)", "rotate(-7deg)", "rotate(6deg)", "rotate(-2deg)", "rotate(0)"],
    stack: ["scale(1)", "translateY(9%) scale(.72,.6)", "translateY(9%) scale(.72,.6)", "scale(1)"],
    dome: ["scale(1)", "scale(1.1,.88)", "translateY(-10%) scale(.94,1.06)", "scale(1)"]
  };
  const durations = { can: 860, folder: 640, stack: 760, dome: 720 };

  class ShellSprite extends HTMLElement {
    connectedCallback() {
      // Mount synchronously: requestAnimationFrame does not fire in a background
      // tab, which would leave the sprite as a raw SVG with no button, no focus
      // target and no reactions. The inline drawing is already parsed by the time
      // the parser upgrades this element, so the retry covers only the rare case
      // of a framework inserting the host before its children.
      this.mount();
      if (!this.querySelector("button")) {
        this.mountFrame = requestAnimationFrame(() => this.mount());
        this.mountTimer = setTimeout(() => this.mount(), 120);
      }
    }
    mount() {
      const svg = this.querySelector("svg");
      const body = svg?.querySelector("[data-body]");
      const gaze = svg?.querySelector("[data-gaze]");
      const eyes = svg?.querySelector("[data-eyes]");
      if (!body || !gaze || !eyes) return;

      let button = this.querySelector("button");
      if (!button) {
        button = document.createElement("button");
        button.type = "button";
        button.setAttribute("aria-label", this.getAttribute("label") || "Greet the character");
        svg.before(button);
        button.append(svg);
      }

      const controller = new AbortController();
      this.controller = controller;
      const options = { signal: controller.signal };
      const motion = matchMedia("(prefers-reduced-motion: reduce)");
      const species = this.getAttribute("species");
      const crew = this.closest("[data-crew]");
      let visible = false;
      let attendingUntil = 0;

      const center = () => gaze.removeAttribute("transform");

      const stopPose = () => {
        this.pose?.cancel();
        clearTimeout(this.faceTimer);
        this.removeAttribute("data-happy");
      };

      const react = (frames, duration) => {
        stopPose();
        if (motion.matches) {
          this.setAttribute("data-happy", "");
          this.faceTimer = setTimeout(() => this.removeAttribute("data-happy"), 650);
        } else {
          this.pose = body.animate(frames.map((transform) => ({ transform })), {
            duration,
            easing: "ease-in-out"
          });
        }
      };

      const scheduleBlink = () => {
        clearTimeout(this.blinkTimer);
        if (!visible || motion.matches) return;
        this.blinkTimer = setTimeout(() => {
          this.blink = eyes.animate(
            [
              { transform: "scaleY(1)" },
              { transform: "scaleY(.22)" },
              { transform: "scaleY(.22)" },
              { transform: "scaleY(1)" }
            ],
            180
          );
          scheduleBlink();
        }, 3800 + Math.random() * 4200);
      };

      const watch = (event) => {
        if (!visible || motion.matches || event.pointerType === "touch" || performance.now() < attendingUntil) return;
        const rect = button.getBoundingClientRect();
        const dx = event.clientX - rect.left - rect.width / 2;
        const dy = event.clientY - rect.top - rect.height / 2;
        clearTimeout(this.gazeTimer);
        if (Math.hypot(dx, dy) > 320) return center();
        const x = Math.abs(dx) > 20 ? Math.sign(dx) : 0;
        const y = Math.abs(dy) > 52 ? Math.sign(dy) : 0;
        gaze.setAttribute("transform", \`translate(\${x} \${y})\`);
        this.gazeTimer = setTimeout(center, 3000);
      };

      document.addEventListener("pointermove", watch, options);
      document.documentElement.addEventListener("pointerleave", center, options);

      const stopGlance = () => {
        clearTimeout(this.glanceTimer);
        clearTimeout(this.gazeTimer);
        attendingUntil = 0;
        center();
      };

      crew?.addEventListener("shell-greet", (event) => {
        const friend = event.target;
        if (friend === this || !visible || motion.matches) return;
        const here = this.getBoundingClientRect();
        const there = friend.getBoundingClientRect();
        const dx = there.left + there.width / 2 - here.left - here.width / 2;
        const dy = there.top + there.height / 2 - here.top - here.height / 2;
        const distance = Math.hypot(dx, dy);
        if (distance > 280) return;
        stopGlance();
        const delay = 110 + 1.4 * distance;
        attendingUntil = performance.now() + delay + 900;
        this.glanceTimer = setTimeout(() => {
          gaze.setAttribute("transform", \`translate(\${Math.sign(dx)} \${Math.abs(dy) > 30 ? Math.sign(dy) : 0})\`);
          this.gazeTimer = setTimeout(center, 900);
        }, delay);
      }, options);

      button.addEventListener("click", () => {
        stopGlance();
        react(reactions[species] || reactions.can, durations[species] || 820);
        this.dispatchEvent(new Event("shell-greet", { bubbles: true }));
      }, options);

      let lastHover = -Infinity;
      let greeted = false;
      const heading = this.closest("h1,h2,h3");
      if (heading) {
        heading.addEventListener("pointerenter", (event) => {
          if (event.pointerType === "touch" || motion.matches || performance.now() - lastHover < 2600) return;
          lastHover = performance.now();
          react(reactions.folder, 560);
        }, options);
      }

      // Page-level events from the uploader, the lifetime list and the FAQ.
      document.addEventListener("shell-event", (event) => {
        if (!visible) return;
        const kind = event.detail;
        if (kind === "nod") react(reactions.dome, 620);
        else if (kind === "hop") react(reactions.can, 860);
      }, options);

      this.observer = new IntersectionObserver(([entry]) => {
        visible = entry.isIntersecting;
        clearTimeout(this.helloTimer);
        if (heading && !greeted && visible && !motion.matches) {
          this.helloTimer = setTimeout(() => {
            greeted = true;
            if (!this.pose || this.pose.playState !== "running") react(reactions.can, 860);
          }, 900);
        }
        if (!visible) stopGlance();
        scheduleBlink();
      });
      this.observer.observe(this);

      motion.addEventListener("change", () => {
        clearTimeout(this.helloTimer);
        stopPose();
        this.blink?.cancel();
        stopGlance();
        scheduleBlink();
      }, options);
    }
    disconnectedCallback() {
      cancelAnimationFrame(this.mountFrame);
      clearTimeout(this.mountTimer);
      this.controller?.abort();
      this.observer?.disconnect();
      this.pose?.cancel();
      this.blink?.cancel();
      for (const timer of [this.blinkTimer, this.faceTimer, this.gazeTimer, this.glanceTimer, this.helloTimer]) clearTimeout(timer);
      this.querySelector("[data-gaze]")?.removeAttribute("transform");
      this.removeAttribute("data-happy");
    }
  }

  customElements.define("shell-sprite", ShellSprite);
})();
</script>
<script>(function () {
  var MAX_BYTES = 100 * 1024 * 1024;
  var STORE = "cdn.links.v7";

  var ICON = {
    down: '<path d="M12 4v12m0 0 4-4m-4 4-4-4M4 20h16"/>',
    copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h8"/>',
    x: '<path d="M6 6l12 12M18 6 6 18"/>',
    out: '<path d="M14 4h6v6m0-6L10 14M18 14v5H5V5h5"/>'
  };

  function icon(name) {
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + ICON[name] + "</svg>";
  }

  function esc(value) {
    var node = document.createElement("div");
    node.textContent = String(value == null ? "" : value);
    return node.innerHTML;
  }

  function fmtBytes(bytes) {
    bytes = Number(bytes) || 0;
    if (!bytes) return "0 B";
    var units = ["B", "KB", "MB", "GB", "TB"];
    var i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    return (bytes / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 1) + " " + units[i];
  }

  function toast(message, bad) {
    var node = document.getElementById("toast");
    if (!node) return;
    node.textContent = message;
    node.className = "toast on" + (bad ? " bad" : "");
    clearTimeout(window.__toast);
    window.__toast = setTimeout(function () { node.className = "toast"; }, 2800);
  }

  function copy(value) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(value).then(
        function () { toast("Copied"); },
        function () { window.prompt("Copy this", value); }
      );
    } else {
      window.prompt("Copy this", value);
    }
  }

  function left(iso) {
    if (!iso) return "no expiry";
    var diff = Date.parse(iso) - Date.now();
    if (diff <= 0) return "expired";
    var minutes = Math.floor(diff / 6e4);
    var hours = Math.floor(minutes / 60);
    var days = Math.floor(hours / 24);
    if (days >= 2) return days + "d " + (hours % 24) + "h left";
    if (hours >= 1) return hours + "h " + (minutes % 60) + "m left";
    return minutes + "m left";
  }

  /* ---------- lifetime schedule: private API only ---------- */

  var LIFETIMES = [
    ["1h", 3600e3, "1 hour"],
    ["6h", 6 * 3600e3, "6 hours"],
    ["12h", 12 * 3600e3, "12 hours"],
    ["1d", 864e5, "1 day"],
    ["3d", 3 * 864e5, "3 days"],
    ["7d", 7 * 864e5, "7 days"],
    ["30d", 30 * 864e5, "30 days"],
    ["90d", 90 * 864e5, "90 days"],
    ["never", null, "never"],
  ];

  var sched = document.getElementById("sched");
  var readoutDate = document.getElementById("ro-date");
  var readoutNote = document.getElementById("ro-note");

  function barWidth(ms) {
    if (ms === null) return 100;
    var ratio = Math.log(ms / 3600e3) / Math.log(2160);
    return Math.max(5, Math.min(100, ratio * 100));
  }

  function readout(ms) {
    if (!readoutDate) return;
    if (ms === null) {
      readoutDate.textContent = "never";
      readoutNote.textContent = "stays until you delete it";
      return;
    }
    readoutDate.textContent = new Date(Date.now() + ms).toISOString().replace("T", " ").slice(0, 16) + " UTC";
    readoutNote.textContent = "swept by the next cron run";
  }

  if (sched) {
    LIFETIMES.forEach(function (entry) {
      var button = document.createElement("button");
      button.type = "button";
      button.className = "life";
      button.setAttribute("aria-pressed", entry[0] === "7d" ? "true" : "false");
      button.innerHTML =
        '<span class="t">' + entry[0] + "</span>" +
        '<span class="bar" aria-hidden="true"><i style="width:' + barWidth(entry[1]) + '%"></i></span>' +
        '<span class="d">' + entry[2] + "</span>";
      button.addEventListener("click", function () {
        Array.prototype.forEach.call(sched.children, function (child) {
          child.setAttribute("aria-pressed", "false");
        });
        button.setAttribute("aria-pressed", "true");
        readout(entry[1]);
        document.dispatchEvent(new CustomEvent("shell-event", { detail: "nod" }));
      });
      sched.appendChild(button);
    });
    readout(7 * 864e5);
  }

  /* ---------- api tabs ---------- */

  var NL = String.fromCharCode(10);

  function joinLines(lines) {
    return lines.join(NL);
  }

  var TABS = [
    {
      verb: "PUT",
      path: "/api/upload",
      tag: "stream in",
      request: joinLines([
        'curl -X PUT "' + location.origin + '/api/upload?filename=clip.mp4&expires=7d" \\\\',
        '  -H "authorization: Bearer ***" \\\\',
        '  -H "content-type: video/mp4" \\\\',
        "  --data-binary @clip.mp4"
      ]),
      response: joinLines([
        "{",
        '  "id": "a4e3c1...",',
        '  "name": "clip.mp4",',
        '  "size": 184320000,',
        '  "expires_at": "2026-11-06T14:43Z",',
        '  "download_url": "/api/files/a4e3c1..."',
        "}"
      ])
    },
    {
      verb: "PUT",
      path: "/public/upload",
      tag: "no key, fixed 7d",
      request: joinLines([
        'curl -X PUT "' + location.origin + '/public/upload?filename=notes.txt" \\\\',
        '  -H "content-type: text/plain" \\\\',
        "  --data-binary @notes.txt"
      ]),
      response: joinLines([
        "{",
        '  "id": "abc123...",',
        '  "name": "notes.txt",',
        '  "expires_at": "2026-11-06T14:43Z",',
        '  "url": "' + location.origin + '/f/abc123..."',
        "}"
      ])
    },
    {
      verb: "GET",
      path: "/api/files",
      tag: "list + search",
      request: joinLines([
        'curl "' + location.origin + '/api/files?search=clip&sort=size&order=desc" \\\\',
        '  -H "authorization: Bearer ***"'
      ]),
      response: joinLines([
        "{",
        '  "data": [ { "id": "a4e3c1...", "name": "clip.mp4", "size": 184320000 } ],',
        '  "pagination": { "cursor": null, "has_more": false },',
        '  "count": 1',
        "}"
      ])
    },
    {
      verb: "GET",
      path: "/api/files/:id",
      tag: "range bytes",
      request: joinLines([
        'curl "' + location.origin + '/api/files/a4e3c1..." \\\\',
        '  -H "range: bytes=0-1023" \\\\',
        '  -H "authorization: Bearer ***"'
      ]),
      response: joinLines([
        "HTTP/1.1 206 Partial Content",
        "content-range: bytes 0-1023/184320000",
        "accept-ranges: bytes",
        "content-type: video/mp4"
      ])
    },
    {
      verb: "DEL",
      path: "/api/files",
      tag: "bulk up to 1000",
      request: joinLines([
        'curl -X DELETE "' + location.origin + '/api/files" \\\\',
        '  -H "authorization: Bearer ***" \\\\',
        '  -H "content-type: application/json" \\\\',
        "  --data @ids.json"
      ]),
      response: '{ "deleted": 2 }'
    }
  ];

  var tabBar = document.getElementById("tabs");
  var pane = document.getElementById("pane");

  function paint(text) {
    var out = "";
    text.split(NL).forEach(function (line) {
      var safe = esc(line);
      if (/^curl|^HTTP/.test(line)) out += '<span class="a">' + safe + "</span>" + NL;
      else if (/^\\s/.test(line)) out += '<span class="n">' + safe + "</span>" + NL;
      else out += '<span class="s">' + safe + "</span>" + NL;
    });
    return out;
  }

  function verbClass(verb) {
    return { PUT: "put", POST: "post", GET: "get", DEL: "del", DELETE: "del" }[verb] || "";
  }

  function selectTab(index) {
    Array.prototype.forEach.call(tabBar.children, function (child, i) {
      child.setAttribute("aria-selected", i === index ? "true" : "false");
      child.setAttribute("tabindex", i === index ? "0" : "-1");
    });
    var tab = TABS[index];
    pane.innerHTML =
      '<div class="req"><div><div class="lbl"><span>request &middot; ' + esc(tab.tag) + "</span>" +
      '<button class="cp" type="button" data-copy="req">copy</button></div>' +
      "<pre>" + paint(tab.request) + "</pre></div>" +
      '<div><div class="lbl"><span>response</span></div><pre>' + paint(tab.response) + "</pre></div></div>";

    var cp = pane.querySelector('[data-copy="req"]');
    if (cp) {
      cp.addEventListener("click", function () {
        copy(tab.request);
        cp.textContent = "copied";
        setTimeout(function () { cp.textContent = "copy"; }, 1600);
      });
    }
  }

  if (tabBar) {
    TABS.forEach(function (tab, index) {
      var button = document.createElement("button");
      button.type = "button";
      button.className = "tab";
      button.setAttribute("role", "tab");
      button.innerHTML = '<span class="v ' + verbClass(tab.verb) + '">' + tab.verb + "</span>" + esc(tab.path);
      button.addEventListener("click", function () { selectTab(index); });
      button.addEventListener("keydown", function (event) {
        var next = null;
        if (event.key === "ArrowRight") next = (index + 1) % TABS.length;
        if (event.key === "ArrowLeft") next = (index - 1 + TABS.length) % TABS.length;
        if (next !== null) {
          event.preventDefault();
          tabBar.children[next].focus();
          selectTab(next);
        }
      });
      tabBar.appendChild(button);
    });
    selectTab(0);
  }

  /* ---------- public uploader ---------- */

  var target = document.getElementById("drop-target");
  var picker = document.getElementById("file-input");
  var pickButton = document.getElementById("pick-button");
  var queue = document.getElementById("queue");
  var panel = document.getElementById("links-panel");
  var list = document.getElementById("links");
  var waiting = [];
  var busy = false;

  function read() {
    try {
      var raw = JSON.parse(localStorage.getItem(STORE) || "[]");
      return Array.isArray(raw) ? raw : [];
    } catch (error) {
      return [];
    }
  }

  function write(entries) {
    try { localStorage.setItem(STORE, JSON.stringify(entries)); } catch (error) {}
  }

  function living(entries) {
    var now = Date.now();
    return entries.filter(function (entry) {
      return entry && entry.id && entry.url && (!entry.expires_at || Date.parse(entry.expires_at) > now);
    });
  }

  function slip(entry) {
    var row = document.createElement("div");
    row.className = "slip";
    row.innerHTML =
      '<div style="min-width:0"><div class="nm">' + esc(entry.name) + "</div>" +
      '<div class="sub">' + fmtBytes(entry.size) + " &middot; /f/" + esc(String(entry.id).slice(0, 6)) + " &middot; " + left(entry.expires_at) + "</div></div>";

    var acts = document.createElement("div");
    acts.className = "acts";

    function makeAction(title, glyph, handler) {
      var node = document.createElement(handler ? "button" : "a");
      node.className = "ib";
      node.title = title;
      node.setAttribute("aria-label", title);
      node.innerHTML = icon(glyph);
      if (handler) {
        node.type = "button";
        node.addEventListener("click", handler);
      } else if (title === "Open") {
        node.href = entry.url;
        node.target = "_blank";
        node.rel = "noopener";
      } else {
        node.href = entry.url + "?download=1";
        node.setAttribute("download", entry.name || "");
      }
      acts.appendChild(node);
    }

    makeAction("Open", "out");
    makeAction("Download", "down");
    makeAction("Copy link", "copy", function () { copy(entry.url); });
    makeAction("Forget", "x", function () {
      write(living(read()).filter(function (item) { return item.id !== entry.id; }));
      render();
    });

    row.appendChild(acts);
    return row;
  }

  function render() {
    var entries = living(read());
    write(entries);
    if (!panel) return;
    panel.hidden = !entries.length;
    list.innerHTML = "";
    entries.forEach(function (entry) { list.appendChild(slip(entry)); });
  }

  var clearButton = document.getElementById("clear-links");
  if (clearButton) {
    clearButton.addEventListener("click", function () {
      if (!confirm("Forget every saved link in this browser? The files stay online until they expire.")) return;
      write([]);
      render();
    });
  }

  if (pickButton && picker) {
    pickButton.addEventListener("click", function (event) {
      event.preventDefault();
      event.stopPropagation();
      picker.click();
    });
  }

  if (picker) {
    picker.addEventListener("change", function () {
      enqueue(picker.files);
      picker.value = "";
    });
  }

  if (target) {
    ["dragenter", "dragover"].forEach(function (name) {
      target.addEventListener(name, function (event) {
        event.preventDefault();
        target.classList.add("over");
      });
    });

    ["dragleave", "drop"].forEach(function (name) {
      target.addEventListener(name, function (event) {
        event.preventDefault();
        target.classList.remove("over");
        if (name === "drop" && event.dataTransfer && event.dataTransfer.files.length) {
          enqueue(event.dataTransfer.files);
        }
      });
    });
  }

  document.addEventListener("paste", function (event) {
    if (event.clipboardData && event.clipboardData.files.length) enqueue(event.clipboardData.files);
  });

  ["dragover", "drop"].forEach(function (name) {
    window.addEventListener(name, function (event) {
      if (!target || !target.contains(event.target)) event.preventDefault();
    });
  });

  function enqueue(files) {
    for (var i = 0; i < files.length; i++) waiting.push(files[i]);
    pump();
  }

  function pump() {
    if (busy || !waiting.length) return;
    busy = true;
    send(waiting.shift(), function () {
      busy = false;
      pump();
    });
  }

  function send(file, done) {
    var row = document.createElement("div");
    row.className = "q";
    row.innerHTML =
      '<div style="min-width:0"><div class="nm">' + esc(file.name) + "</div>" +
      '<div class="sub"><span class="meter"><i></i></span><span class="st">queued</span></div></div>';
    queue.insertBefore(row, queue.firstChild);

    var state = row.querySelector(".st");
    var fill = row.querySelector(".meter i");

    function fail(message) {
      row.classList.add("failed");
      state.textContent = "failed";
      if (fill.parentNode) fill.parentNode.style.display = "none";
      var note = document.createElement("div");
      note.className = "err";
      note.textContent = message;
      row.appendChild(note);
    }

    if (file.size > MAX_BYTES) {
      fail("Over the 100 MB limit. This one is " + fmtBytes(file.size) + ".");
      return done();
    }

    state.textContent = "0%";

    var xhr = new XMLHttpRequest();
    xhr.open("PUT", "/public/upload?filename=" + encodeURIComponent(file.name));
    xhr.setRequestHeader("Content-Type", file.type || "application/octet-stream");

    xhr.upload.addEventListener("progress", function (event) {
      if (!event.lengthComputable) return;
      var percent = Math.round((event.loaded / event.total) * 100);
      fill.style.width = percent + "%";
      state.textContent = percent + "%";
    });

    xhr.addEventListener("load", function () {
      var data = {};
      try { data = JSON.parse(xhr.responseText); } catch (error) {}

      if (xhr.status >= 200 && xhr.status < 300 && data.url) {
        row.remove();
        var entries = living(read()).filter(function (item) { return item.id !== data.id; });
        entries.unshift({
          id: data.id,
          name: data.name,
          size: data.size,
          content_type: data.content_type,
          url: data.url,
          expires_at: data.expires_at
        });
        write(entries.slice(0, 100));
        render();
        toast("Link ready");
        document.dispatchEvent(new CustomEvent("shell-event", { detail: "hop" }));
      } else {
        fail((data.error && data.error.message) || "Upload failed. Try again.");
      }
      done();
    });

    xhr.addEventListener("error", function () {
      fail("Connection dropped before the upload finished.");
      done();
    });

    xhr.send(file);
  }

  render();

  /* ---------- faq + character reactions ---------- */

  var qs = document.querySelector(".qs");
  if (qs) {
    Array.prototype.forEach.call(qs.querySelectorAll("details"), function (item) {
      item.addEventListener("toggle", function () {
        if (item.open) document.dispatchEvent(new CustomEvent("shell-event", { detail: "nod" }));
      });
    });
  }

  /* ---------- sign in ---------- */

  var form = document.getElementById("login");
  var keyField = document.getElementById("key");
  var errorBox = document.getElementById("login-err");
  var label = document.getElementById("login-label");
  var submit = document.getElementById("login-btn");
  var reveal = document.getElementById("reveal");

  if (reveal && keyField) {
    reveal.addEventListener("click", function () {
      keyField.type = keyField.type === "password" ? "text" : "password";
      reveal.setAttribute("aria-label", keyField.type === "password" ? "Show key" : "Hide key");
    });
  }

  if (form) {
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var token = keyField.value.trim();
      errorBox.classList.remove("on");

      if (!token) {
        errorBox.textContent = "Enter your API key to continue.";
        errorBox.classList.add("on");
        keyField.focus();
        return;
      }

      submit.disabled = true;
      label.textContent = "signing in...";

      fetch("/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ token: token })
      })
        .then(function (response) {
          return response.json().then(function (data) {
            if (!response.ok) throw new Error((data.error && data.error.message) || "Login failed.");
            return data;
          });
        })
        .then(function () { location.href = "/dashboard"; })
        .catch(function (error) {
          errorBox.textContent = error.message;
          errorBox.classList.add("on");
          submit.disabled = false;
          label.textContent = "sign in";
        });
    });
  }
})();
</script>
</body>
</html>`
  );
}


/* ============================================================
   DOCUMENTATION
   ============================================================ */

const VERB_CLASS = { PUT: "put", POST: "post", GET: "get", DELETE: "del" };

function endpointBlock({ verb, path, tag, note, blocks = [] }) {
  const body = blocks
    .map(
      (block) =>
        '<div class="lbl"><span>' + block.label + "</span></div><pre>" + block.code + "</pre>"
    )
    .join("");

  const toneClass = VERB_CLASS[verb] || "";

  return (
    '<div class="ep"><div class="ep-in"><div class="ep-h">' +
    '<span class="v ' + toneClass + '">' + verb + "</span>" +
    '<span class="p">' + path + "</span>" +
    (tag ? '<span class="tag">' + tag + "</span>" : "") +
    "</div>" +
    '<div class="ep-b">' +
    (note ? "<p>" + note + "</p>" : "") +
    body +
    "</div></div></div>"
  );
}

function docsPage() {
  const code = (value) => "<code>" + value + "</code>";

  const publicSection =
    endpointBlock({
      verb: "PUT",
      path: "/public/upload",
      tag: "no auth",
      note:
        "Open upload with a " + code("100 MB") + " cap and a fixed seven-day term. " +
        code("Content-Length") +
        " is required. HTML and SVG are stored as " +
        code("application/octet-stream") +
        " and served as downloads rather than rendered. Send " +
        code("POST") +
        " with " +
        code("multipart/form-data") +
        " and a " +
        code("file") +
        " field if you prefer form uploads.",
      blocks: [
        {
          label: "Request",
          code:
            '<span class="a">curl</span> -X PUT \\' +
            '\n  <span class="s">"https://YOUR-WORKER/public/upload?filename=notes.txt"</span> \\' +
            '\n  -H <span class="n">"content-type: text/plain"</span> \\' +
            '\n  --data-binary <span class="n">"@notes.txt"</span>',
        },
        {
          label: "Response",
          code:
            "{\n" +
            '  <span class="s">"object"</span>: <span class="a">"file"</span>,\n' +
            '  <span class="s">"id"</span>: <span class="a">"abc123..."</span>,\n' +
            '  <span class="s">"expires_at"</span>: <span class="a">"..."</span>,\n' +
            '  <span class="s">"url"</span>: <span class="a">"https://YOUR-WORKER/f/abc123..."</span>\n' +
            "}",
        },
      ],
    }) +
    endpointBlock({
      verb: "GET",
      path: "/f/:id",
      tag: "no auth",
      note:
        "Serves publicly uploaded files only; private objects return " +
        code("404") +
        " here. A browser gets a viewer page, anything that does not ask for " +
        code("text/html") +
        " gets the bytes. Add " +
        code("?raw=1") +
        " for bytes from a browser or " +
        code("?download=1") +
        " to force an attachment. " +
        code("Range") +
        " requests return " +
        code("206") +
        " and expired links return " +
        code("410") +
        ".",
    });

  const statusSection =
    endpointBlock({
      verb: "GET",
      path: "/api/health",
      blocks: [
        {
          label: "Response",
          code:
            "{\n" +
            '  <span class="s">"object"</span>: <span class="a">"health"</span>,\n' +
            '  <span class="s">"status"</span>: <span class="a">"ok"</span>,\n' +
            '  <span class="s">"version"</span>: <span class="a">"' + VERSION + '"</span>,\n' +
            '  <span class="s">"bucket"</span>: <span class="a">"' + BUCKET_NAME + '"</span>\n' +
            "}",
        },
      ],
    }) +
    endpointBlock({
      verb: "GET",
      path: "/api/stats",
      blocks: [
        {
          label: "Response",
          code:
            "{\n" +
            '  <span class="s">"files"</span>: <span class="a">12</span>,\n' +
            '  <span class="s">"public_files"</span>: <span class="a">3</span>,\n' +
            '  <span class="s">"bytes"</span>: <span class="a">48192031</span>,\n' +
            '  <span class="s">"formatted_bytes"</span>: <span class="a">"45.96 MB"</span>,\n' +
            '  <span class="s">"expired"</span>: <span class="a">0</span>\n' +
            "}",
        },
      ],
    });

  const uploadSection =
    endpointBlock({
      verb: "PUT",
      path: "/api/upload",
      note:
        "Streaming upload. The body pipes straight into R2 with no size cap. This is the " +
        "endpoint where you choose the lifetime.",
      blocks: [
        {
          label: "Request",
          code:
            '<span class="a">curl</span> -X PUT \\' +
            '\n  <span class="s">"https://YOUR-WORKER/api/upload?filename=video.mp4&amp;expires=7d"</span> \\' +
            '\n  -H <span class="n">"authorization: Bearer ***"</span> \\' +
            '\n  -H <span class="n">"content-type: video/mp4"</span> \\' +
            '\n  --data-binary <span class="n">"@video.mp4"</span>',
        },
      ],
    }) +
    endpointBlock({
      verb: "POST",
      path: "/api/upload",
      note: "Multipart form upload, for browser forms and " + code("curl -F") + ".",
      blocks: [
        {
          label: "Request",
          code:
            '<span class="a">curl</span> -X POST \\' +
            '\n  <span class="s">"https://YOUR-WORKER/api/upload?expires=30d"</span> \\' +
            '\n  -H <span class="n">"authorization: Bearer ***"</span> \\' +
            '\n  -F <span class="n">"file=@document.pdf"</span>',
        },
      ],
    });

  const fileSection =
    endpointBlock({
      verb: "GET",
      path: "/api/files",
      note:
        "Query parameters: " +
        code("limit") + ", " + code("cursor") + ", " + code("search") + ", " +
        code("type") + ", " + code("sort") + " (uploaded | name | size), " +
        code("order") + " (asc | desc).",
      blocks: [
        {
          label: "Response",
          code:
            "{\n" +
            '  <span class="s">"object"</span>: <span class="a">"list"</span>,\n' +
            '  <span class="s">"data"</span>: [\n' +
            "    {\n" +
            '      <span class="s">"id"</span>: <span class="a">"abc123..."</span>,\n' +
            '      <span class="s">"name"</span>: <span class="a">"photo.jpg"</span>,\n' +
            '      <span class="s">"size"</span>: <span class="a">245821</span>,\n' +
            '      <span class="s">"visibility"</span>: <span class="a">"private"</span>\n' +
            "    }\n" +
            "  ],\n" +
            '  <span class="s">"count"</span>: <span class="a">1</span>\n' +
            "}",
        },
      ],
    }) +
    endpointBlock({
      verb: "GET",
      path: "/api/files/:id",
      note:
        "Streams inline by default. Add " + code("?download=1") + " to force an attachment. " +
        code("Range") + " requests return " + code("206") + " with a " + code("Content-Range") + " header.",
    }) +
    endpointBlock({
      verb: "DELETE",
      path: "/api/files/:id",
      blocks: [
        {
          label: "Response",
          code: '{ <span class="s">"object"</span>: <span class="a">"file"</span>, <span class="s">"deleted"</span>: <span class="a">true</span> }',
        },
      ],
    }) +
    endpointBlock({
      verb: "DELETE",
      path: "/api/files",
      note: "Bulk delete, up to 1000 IDs per call.",
      blocks: [
        {
          label: "Request",
          code:
            '<span class="a">curl</span> -X DELETE \\' +
            '\n  <span class="s">"https://YOUR-WORKER/api/files"</span> \\' +
            '\n  -H <span class="n">"authorization: Bearer ***"</span> \\' +
            '\n  -H <span class="n">"content-type: application/json"</span> \\' +
            '\n  --data <span class="n">"@ids.json"</span>',
        },
        {
          label: "ids.json",
          code: '{ <span class="s">"ids"</span>: [<span class="a">"abc123"</span>, <span class="a">"def456"</span>] }',
        },
      ],
    });

  const lifetimes = [
    ["1h", "1 hour", ""],
    ["6h", "6 hours", ""],
    ["12h", "12 hours", ""],
    ["1d", "1 day", ""],
    ["3d", "3 days", ""],
    ["7d", "7 days", "fixed for public uploads"],
    ["30d", "30 days", ""],
    ["90d", "90 days", ""],
    ["never", "no expiration", ""],
  ];

  const table =
    '<div class="tablewrap-x"><table class="exp"><thead><tr><th>Value</th><th>Lifetime</th><th></th></tr></thead><tbody>' +
    lifetimes
      .map(
        (row) =>
          "<tr><td>" + row[0] + "</td><td>" + row[1] + "</td><td>" +
          (row[2] ? '<span class="pill warn">' + row[2] + "</span>" : "") +
          "</td></tr>"
      )
      .join("") +
    "</tbody></table></div>";

  return htmlPage(
    `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>api documentation &mdash; content delivery</title>
<meta name="description" content="REST API reference for Content Delivery: uploads, expiration, listing, downloads, stats, and deletion.">
<meta name="theme-color" content="#ffffff">
${HEAD}
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
${siteHeader("docs")}
<main id="main">
<div class="doc">
  <div class="doc-h">
    <span class="eyebrow">reference</span>
    <h1>API documentation</h1>
    <p>An authenticated REST API over your Cloudflare R2 bucket, plus one open endpoint for public sharing. Streaming upload and download, per-file expiration, search, sorting and bulk deletion.</p>
    <div class="note">
      ${icon("key", 17)}
      <div>Everything under <code>/api/</code> needs <code>authorization: Bearer YOUR_API_KEY</code>. The Worker reads the key from its <code>API_KEY</code> secret. <code>/public/upload</code> and <code>/f/:id</code> are the only open routes.</div>
    </div>
  </div>

  <div class="grp">public &mdash; no key</div>
  ${publicSection}

  <div class="grp">status</div>
  ${statusSection}

  <div class="grp">uploads</div>
  ${uploadSection}

  <div class="grp">files</div>
  ${fileSection}

  <div class="grp" id="lifetimes">lifetime values</div>
  <p style="margin-top:16px;font-size:15.5px;color:var(--text);max-width:62ch">Accepted by the private API at upload. Public uploads ignore this and always get seven days.</p>
  ${table}
</div>
</main>
${siteFooter()}
<script>// Character motion for content delivery. Load once; registers the custom element.
(() => {
  if (customElements.get("shell-sprite")) return;

  const reactions = {
    can: ["scale(1)", "scale(1.16,.78)", "translateY(-15%) scale(.9,1.12)", "translateY(-4%) scale(1.02,.96)", "scale(1)"],
    folder: ["rotate(0)", "rotate(-7deg)", "rotate(6deg)", "rotate(-2deg)", "rotate(0)"],
    stack: ["scale(1)", "translateY(9%) scale(.72,.6)", "translateY(9%) scale(.72,.6)", "scale(1)"],
    dome: ["scale(1)", "scale(1.1,.88)", "translateY(-10%) scale(.94,1.06)", "scale(1)"]
  };
  const durations = { can: 860, folder: 640, stack: 760, dome: 720 };

  class ShellSprite extends HTMLElement {
    connectedCallback() {
      // Mount synchronously: requestAnimationFrame does not fire in a background
      // tab, which would leave the sprite as a raw SVG with no button, no focus
      // target and no reactions. The inline drawing is already parsed by the time
      // the parser upgrades this element, so the retry covers only the rare case
      // of a framework inserting the host before its children.
      this.mount();
      if (!this.querySelector("button")) {
        this.mountFrame = requestAnimationFrame(() => this.mount());
        this.mountTimer = setTimeout(() => this.mount(), 120);
      }
    }
    mount() {
      const svg = this.querySelector("svg");
      const body = svg?.querySelector("[data-body]");
      const gaze = svg?.querySelector("[data-gaze]");
      const eyes = svg?.querySelector("[data-eyes]");
      if (!body || !gaze || !eyes) return;

      let button = this.querySelector("button");
      if (!button) {
        button = document.createElement("button");
        button.type = "button";
        button.setAttribute("aria-label", this.getAttribute("label") || "Greet the character");
        svg.before(button);
        button.append(svg);
      }

      const controller = new AbortController();
      this.controller = controller;
      const options = { signal: controller.signal };
      const motion = matchMedia("(prefers-reduced-motion: reduce)");
      const species = this.getAttribute("species");
      const crew = this.closest("[data-crew]");
      let visible = false;
      let attendingUntil = 0;

      const center = () => gaze.removeAttribute("transform");

      const stopPose = () => {
        this.pose?.cancel();
        clearTimeout(this.faceTimer);
        this.removeAttribute("data-happy");
      };

      const react = (frames, duration) => {
        stopPose();
        if (motion.matches) {
          this.setAttribute("data-happy", "");
          this.faceTimer = setTimeout(() => this.removeAttribute("data-happy"), 650);
        } else {
          this.pose = body.animate(frames.map((transform) => ({ transform })), {
            duration,
            easing: "ease-in-out"
          });
        }
      };

      const scheduleBlink = () => {
        clearTimeout(this.blinkTimer);
        if (!visible || motion.matches) return;
        this.blinkTimer = setTimeout(() => {
          this.blink = eyes.animate(
            [
              { transform: "scaleY(1)" },
              { transform: "scaleY(.22)" },
              { transform: "scaleY(.22)" },
              { transform: "scaleY(1)" }
            ],
            180
          );
          scheduleBlink();
        }, 3800 + Math.random() * 4200);
      };

      const watch = (event) => {
        if (!visible || motion.matches || event.pointerType === "touch" || performance.now() < attendingUntil) return;
        const rect = button.getBoundingClientRect();
        const dx = event.clientX - rect.left - rect.width / 2;
        const dy = event.clientY - rect.top - rect.height / 2;
        clearTimeout(this.gazeTimer);
        if (Math.hypot(dx, dy) > 320) return center();
        const x = Math.abs(dx) > 20 ? Math.sign(dx) : 0;
        const y = Math.abs(dy) > 52 ? Math.sign(dy) : 0;
        gaze.setAttribute("transform", \`translate(\${x} \${y})\`);
        this.gazeTimer = setTimeout(center, 3000);
      };

      document.addEventListener("pointermove", watch, options);
      document.documentElement.addEventListener("pointerleave", center, options);

      const stopGlance = () => {
        clearTimeout(this.glanceTimer);
        clearTimeout(this.gazeTimer);
        attendingUntil = 0;
        center();
      };

      crew?.addEventListener("shell-greet", (event) => {
        const friend = event.target;
        if (friend === this || !visible || motion.matches) return;
        const here = this.getBoundingClientRect();
        const there = friend.getBoundingClientRect();
        const dx = there.left + there.width / 2 - here.left - here.width / 2;
        const dy = there.top + there.height / 2 - here.top - here.height / 2;
        const distance = Math.hypot(dx, dy);
        if (distance > 280) return;
        stopGlance();
        const delay = 110 + 1.4 * distance;
        attendingUntil = performance.now() + delay + 900;
        this.glanceTimer = setTimeout(() => {
          gaze.setAttribute("transform", \`translate(\${Math.sign(dx)} \${Math.abs(dy) > 30 ? Math.sign(dy) : 0})\`);
          this.gazeTimer = setTimeout(center, 900);
        }, delay);
      }, options);

      button.addEventListener("click", () => {
        stopGlance();
        react(reactions[species] || reactions.can, durations[species] || 820);
        this.dispatchEvent(new Event("shell-greet", { bubbles: true }));
      }, options);

      let lastHover = -Infinity;
      let greeted = false;
      const heading = this.closest("h1,h2,h3");
      if (heading) {
        heading.addEventListener("pointerenter", (event) => {
          if (event.pointerType === "touch" || motion.matches || performance.now() - lastHover < 2600) return;
          lastHover = performance.now();
          react(reactions.folder, 560);
        }, options);
      }

      // Page-level events from the uploader, the lifetime list and the FAQ.
      document.addEventListener("shell-event", (event) => {
        if (!visible) return;
        const kind = event.detail;
        if (kind === "nod") react(reactions.dome, 620);
        else if (kind === "hop") react(reactions.can, 860);
      }, options);

      this.observer = new IntersectionObserver(([entry]) => {
        visible = entry.isIntersecting;
        clearTimeout(this.helloTimer);
        if (heading && !greeted && visible && !motion.matches) {
          this.helloTimer = setTimeout(() => {
            greeted = true;
            if (!this.pose || this.pose.playState !== "running") react(reactions.can, 860);
          }, 900);
        }
        if (!visible) stopGlance();
        scheduleBlink();
      });
      this.observer.observe(this);

      motion.addEventListener("change", () => {
        clearTimeout(this.helloTimer);
        stopPose();
        this.blink?.cancel();
        stopGlance();
        scheduleBlink();
      }, options);
    }
    disconnectedCallback() {
      cancelAnimationFrame(this.mountFrame);
      clearTimeout(this.mountTimer);
      this.controller?.abort();
      this.observer?.disconnect();
      this.pose?.cancel();
      this.blink?.cancel();
      for (const timer of [this.blinkTimer, this.faceTimer, this.gazeTimer, this.glanceTimer, this.helloTimer]) clearTimeout(timer);
      this.querySelector("[data-gaze]")?.removeAttribute("transform");
      this.removeAttribute("data-happy");
    }
  }

  customElements.define("shell-sprite", ShellSprite);
})();
</script>
</body>
</html>`
  );
}


/* ============================================================
   STATUS PAGES
   ============================================================ */

function statusPage({ status, code, title, message, tone, species }) {
  return htmlPage(
    `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>${title} &mdash; content delivery</title>
<meta name="theme-color" content="#ffffff">
${HEAD}
</head>
<body>
${siteHeader("")}
<main id="main">
<div class="status">
  <div class="box">
    ${sprite(species || "dome", "Say hello to the dome", "92px")}
    <div class="code">${code}</div>
    <h1>${title}</h1>
    <p>${message}</p>
    <div class="a"><a class="btn dark" href="/">back to the drop</a><a class="btn" href="/docs">api docs</a></div>
  </div>
</div>
</main>
${siteFooter()}
<script>// Character motion for content delivery. Load once; registers the custom element.
(() => {
  if (customElements.get("shell-sprite")) return;

  const reactions = {
    can: ["scale(1)", "scale(1.16,.78)", "translateY(-15%) scale(.9,1.12)", "translateY(-4%) scale(1.02,.96)", "scale(1)"],
    folder: ["rotate(0)", "rotate(-7deg)", "rotate(6deg)", "rotate(-2deg)", "rotate(0)"],
    stack: ["scale(1)", "translateY(9%) scale(.72,.6)", "translateY(9%) scale(.72,.6)", "scale(1)"],
    dome: ["scale(1)", "scale(1.1,.88)", "translateY(-10%) scale(.94,1.06)", "scale(1)"]
  };
  const durations = { can: 860, folder: 640, stack: 760, dome: 720 };

  class ShellSprite extends HTMLElement {
    connectedCallback() {
      // Mount synchronously: requestAnimationFrame does not fire in a background
      // tab, which would leave the sprite as a raw SVG with no button, no focus
      // target and no reactions. The inline drawing is already parsed by the time
      // the parser upgrades this element, so the retry covers only the rare case
      // of a framework inserting the host before its children.
      this.mount();
      if (!this.querySelector("button")) {
        this.mountFrame = requestAnimationFrame(() => this.mount());
        this.mountTimer = setTimeout(() => this.mount(), 120);
      }
    }
    mount() {
      const svg = this.querySelector("svg");
      const body = svg?.querySelector("[data-body]");
      const gaze = svg?.querySelector("[data-gaze]");
      const eyes = svg?.querySelector("[data-eyes]");
      if (!body || !gaze || !eyes) return;

      let button = this.querySelector("button");
      if (!button) {
        button = document.createElement("button");
        button.type = "button";
        button.setAttribute("aria-label", this.getAttribute("label") || "Greet the character");
        svg.before(button);
        button.append(svg);
      }

      const controller = new AbortController();
      this.controller = controller;
      const options = { signal: controller.signal };
      const motion = matchMedia("(prefers-reduced-motion: reduce)");
      const species = this.getAttribute("species");
      const crew = this.closest("[data-crew]");
      let visible = false;
      let attendingUntil = 0;

      const center = () => gaze.removeAttribute("transform");

      const stopPose = () => {
        this.pose?.cancel();
        clearTimeout(this.faceTimer);
        this.removeAttribute("data-happy");
      };

      const react = (frames, duration) => {
        stopPose();
        if (motion.matches) {
          this.setAttribute("data-happy", "");
          this.faceTimer = setTimeout(() => this.removeAttribute("data-happy"), 650);
        } else {
          this.pose = body.animate(frames.map((transform) => ({ transform })), {
            duration,
            easing: "ease-in-out"
          });
        }
      };

      const scheduleBlink = () => {
        clearTimeout(this.blinkTimer);
        if (!visible || motion.matches) return;
        this.blinkTimer = setTimeout(() => {
          this.blink = eyes.animate(
            [
              { transform: "scaleY(1)" },
              { transform: "scaleY(.22)" },
              { transform: "scaleY(.22)" },
              { transform: "scaleY(1)" }
            ],
            180
          );
          scheduleBlink();
        }, 3800 + Math.random() * 4200);
      };

      const watch = (event) => {
        if (!visible || motion.matches || event.pointerType === "touch" || performance.now() < attendingUntil) return;
        const rect = button.getBoundingClientRect();
        const dx = event.clientX - rect.left - rect.width / 2;
        const dy = event.clientY - rect.top - rect.height / 2;
        clearTimeout(this.gazeTimer);
        if (Math.hypot(dx, dy) > 320) return center();
        const x = Math.abs(dx) > 20 ? Math.sign(dx) : 0;
        const y = Math.abs(dy) > 52 ? Math.sign(dy) : 0;
        gaze.setAttribute("transform", \`translate(\${x} \${y})\`);
        this.gazeTimer = setTimeout(center, 3000);
      };

      document.addEventListener("pointermove", watch, options);
      document.documentElement.addEventListener("pointerleave", center, options);

      const stopGlance = () => {
        clearTimeout(this.glanceTimer);
        clearTimeout(this.gazeTimer);
        attendingUntil = 0;
        center();
      };

      crew?.addEventListener("shell-greet", (event) => {
        const friend = event.target;
        if (friend === this || !visible || motion.matches) return;
        const here = this.getBoundingClientRect();
        const there = friend.getBoundingClientRect();
        const dx = there.left + there.width / 2 - here.left - here.width / 2;
        const dy = there.top + there.height / 2 - here.top - here.height / 2;
        const distance = Math.hypot(dx, dy);
        if (distance > 280) return;
        stopGlance();
        const delay = 110 + 1.4 * distance;
        attendingUntil = performance.now() + delay + 900;
        this.glanceTimer = setTimeout(() => {
          gaze.setAttribute("transform", \`translate(\${Math.sign(dx)} \${Math.abs(dy) > 30 ? Math.sign(dy) : 0})\`);
          this.gazeTimer = setTimeout(center, 900);
        }, delay);
      }, options);

      button.addEventListener("click", () => {
        stopGlance();
        react(reactions[species] || reactions.can, durations[species] || 820);
        this.dispatchEvent(new Event("shell-greet", { bubbles: true }));
      }, options);

      let lastHover = -Infinity;
      let greeted = false;
      const heading = this.closest("h1,h2,h3");
      if (heading) {
        heading.addEventListener("pointerenter", (event) => {
          if (event.pointerType === "touch" || motion.matches || performance.now() - lastHover < 2600) return;
          lastHover = performance.now();
          react(reactions.folder, 560);
        }, options);
      }

      // Page-level events from the uploader, the lifetime list and the FAQ.
      document.addEventListener("shell-event", (event) => {
        if (!visible) return;
        const kind = event.detail;
        if (kind === "nod") react(reactions.dome, 620);
        else if (kind === "hop") react(reactions.can, 860);
      }, options);

      this.observer = new IntersectionObserver(([entry]) => {
        visible = entry.isIntersecting;
        clearTimeout(this.helloTimer);
        if (heading && !greeted && visible && !motion.matches) {
          this.helloTimer = setTimeout(() => {
            greeted = true;
            if (!this.pose || this.pose.playState !== "running") react(reactions.can, 860);
          }, 900);
        }
        if (!visible) stopGlance();
        scheduleBlink();
      });
      this.observer.observe(this);

      motion.addEventListener("change", () => {
        clearTimeout(this.helloTimer);
        stopPose();
        this.blink?.cancel();
        stopGlance();
        scheduleBlink();
      }, options);
    }
    disconnectedCallback() {
      cancelAnimationFrame(this.mountFrame);
      clearTimeout(this.mountTimer);
      this.controller?.abort();
      this.observer?.disconnect();
      this.pose?.cancel();
      this.blink?.cancel();
      for (const timer of [this.blinkTimer, this.faceTimer, this.gazeTimer, this.glanceTimer, this.helloTimer]) clearTimeout(timer);
      this.querySelector("[data-gaze]")?.removeAttribute("transform");
      this.removeAttribute("data-happy");
    }
  }

  customElements.define("shell-sprite", ShellSprite);
})();
</script>
</body>
</html>`,
    status
  );
}

function notFoundPage() {
  return statusPage({
    status: 404,
    code: "404",
    title: "That page does not exist",
    message:
      "The link may be wrong, or the file may have been deleted. Head back and send a new one.",
  });
}

function expiredPage() {
  return statusPage({
    status: 410,
    code: "410",
    title: "This link has expired",
    message:
      "Public files are kept for seven days and then deleted. Ask whoever sent it to upload the file again.",
    tone: "warn",
    species: "folder",
  });
}

/* ============================================================
   PREVIEW PAGE
   ============================================================ */

function previewGlyph(type) {
  type = String(type || "").toLowerCase();
  if (type.startsWith("image/")) return "img";
  if (type.startsWith("video/")) return "vid";
  if (type.startsWith("audio/")) return "aud";
  if (type.includes("pdf")) return "pdf";
  if (type.includes("zip") || type.includes("compressed")) return "zip";
  if (type.includes("json") || type.startsWith("text/")) return "txt";
  return "bin";
}

const GLYPHS = {
  img: '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="8.5" cy="9.5" r="1.6"/><path d="M21 16l-5-5-6 6"/>',
  vid: '<rect x="3" y="5" width="13" height="14" rx="2"/><path d="M16 10l5-3v10l-5-3z"/>',
  aud: '<path d="M4 10v4M8 7v10M12 4v16M16 8v8M20 11v2"/>',
  pdf: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>',
  zip: '<path d="M4 6h16v14H4z"/><path d="M12 6v6M10 12h4M12 15v3"/>',
  txt: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5M8 13h8M8 17h5"/>',
  bin: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>',
};

function glyphSvg(name) {
  return (
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" ' +
    'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    (GLYPHS[name] || GLYPHS.bin) +
    "</svg>"
  );
}

function previewPage(file) {
  const raw = PUBLIC_PREFIX + encodeURIComponent(file.id) + "?raw=1";
  const download = PUBLIC_PREFIX + encodeURIComponent(file.id) + "?download=1";
  const type = String(file.type || "").toLowerCase();
  const name = htmlEscape(file.name);

  let media;

  if (type.startsWith("image/")) {
    media = '<img src="' + raw + '" alt="' + name + '">';
  } else if (type.startsWith("video/")) {
    media = '<video src="' + raw + '" controls playsinline preload="metadata"></video>';
  } else if (type.startsWith("audio/")) {
    media = '<audio src="' + raw + '" controls preload="metadata"></audio>';
  } else if (type.includes("pdf")) {
    media = '<iframe src="' + raw + '" title="' + name + '"></iframe>';
  } else if (
    type.startsWith("text/") ||
    type.includes("json") ||
    type.includes("csv") ||
    type.includes("xml")
  ) {
    media = '<pre id="text">Loading&hellip;</pre>';
  } else {
    media =
      '<div class="nopv">' +
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M2 12s3.5-6.5 10-6.5S22 12 22 12s-3.5 6.5-10 6.5S2 12 2 12z"/><path d="M3 3l18 18"/></svg>' +
      "<span>No preview for this file type. Download it to open.</span></div>";
  }

  return htmlPage(
    `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>${name} &mdash; content delivery</title>
<meta name="theme-color" content="#ffffff">
${HEAD}
</head>
<body>
${siteHeader("")}
<main id="main">
<div class="pv">
  <div class="pv-card">
    <div class="pv-in">
      <div class="pv-h">
        <div class="g">${glyphSvg(previewGlyph(file.type))}</div>
        <div class="meta">
          <div class="n" title="${name}">${name}</div>
          <div class="s">${formatBytes(file.size)} &middot; ${htmlEscape(
      file.type
    )} &middot; <b>${relativeTime(file.expiresAt)}</b></div>
        </div>
        <div class="acts">
          <a class="btn dark sm" href="${download}" download>download</a>
          <a class="btn sm" href="${raw}" target="_blank" rel="noopener">raw</a>
        </div>
      </div>
      <div class="pv-b">${media}</div>
      <div class="pv-f">
        <input id="link" type="text" readonly aria-label="Link to this file">
        <button id="copy" class="btn" type="button"><span id="copy-label">copy link</span></button>
      </div>
    </div>
  </div>
</div>
<p class="pv-foot">This link deletes itself on ${relativeTime(file.expiresAt)}. <a href="/">Send a file of your own</a>.</p>
</main>
${siteFooter()}
<script>
(function () {
  var field = document.getElementById("link");
  var copy = document.getElementById("copy");
  var label = document.getElementById("copy-label");

  field.value = location.origin + location.pathname;
  field.addEventListener("focus", function () { field.select(); });

  copy.addEventListener("click", function () {
    var mark = function () {
      label.textContent = "copied";
      setTimeout(function () { label.textContent = "copy link"; }, 1600);
    };
    var manual = function () {
      field.select();
      document.execCommand("copy");
      mark();
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(field.value).then(mark, manual);
    } else {
      manual();
    }
  });

  var pre = document.getElementById("text");
  if (pre) {
    fetch(location.pathname + "?raw=1")
      .then(function (response) { return response.text(); })
      .then(function (body) { pre.textContent = body.slice(0, 300000); })
      .catch(function () { pre.textContent = "Could not load this file."; });
  }
})();
</script>
<script>// Character motion for content delivery. Load once; registers the custom element.
(() => {
  if (customElements.get("shell-sprite")) return;

  const reactions = {
    can: ["scale(1)", "scale(1.16,.78)", "translateY(-15%) scale(.9,1.12)", "translateY(-4%) scale(1.02,.96)", "scale(1)"],
    folder: ["rotate(0)", "rotate(-7deg)", "rotate(6deg)", "rotate(-2deg)", "rotate(0)"],
    stack: ["scale(1)", "translateY(9%) scale(.72,.6)", "translateY(9%) scale(.72,.6)", "scale(1)"],
    dome: ["scale(1)", "scale(1.1,.88)", "translateY(-10%) scale(.94,1.06)", "scale(1)"]
  };
  const durations = { can: 860, folder: 640, stack: 760, dome: 720 };

  class ShellSprite extends HTMLElement {
    connectedCallback() {
      // Mount synchronously: requestAnimationFrame does not fire in a background
      // tab, which would leave the sprite as a raw SVG with no button, no focus
      // target and no reactions. The inline drawing is already parsed by the time
      // the parser upgrades this element, so the retry covers only the rare case
      // of a framework inserting the host before its children.
      this.mount();
      if (!this.querySelector("button")) {
        this.mountFrame = requestAnimationFrame(() => this.mount());
        this.mountTimer = setTimeout(() => this.mount(), 120);
      }
    }
    mount() {
      const svg = this.querySelector("svg");
      const body = svg?.querySelector("[data-body]");
      const gaze = svg?.querySelector("[data-gaze]");
      const eyes = svg?.querySelector("[data-eyes]");
      if (!body || !gaze || !eyes) return;

      let button = this.querySelector("button");
      if (!button) {
        button = document.createElement("button");
        button.type = "button";
        button.setAttribute("aria-label", this.getAttribute("label") || "Greet the character");
        svg.before(button);
        button.append(svg);
      }

      const controller = new AbortController();
      this.controller = controller;
      const options = { signal: controller.signal };
      const motion = matchMedia("(prefers-reduced-motion: reduce)");
      const species = this.getAttribute("species");
      const crew = this.closest("[data-crew]");
      let visible = false;
      let attendingUntil = 0;

      const center = () => gaze.removeAttribute("transform");

      const stopPose = () => {
        this.pose?.cancel();
        clearTimeout(this.faceTimer);
        this.removeAttribute("data-happy");
      };

      const react = (frames, duration) => {
        stopPose();
        if (motion.matches) {
          this.setAttribute("data-happy", "");
          this.faceTimer = setTimeout(() => this.removeAttribute("data-happy"), 650);
        } else {
          this.pose = body.animate(frames.map((transform) => ({ transform })), {
            duration,
            easing: "ease-in-out"
          });
        }
      };

      const scheduleBlink = () => {
        clearTimeout(this.blinkTimer);
        if (!visible || motion.matches) return;
        this.blinkTimer = setTimeout(() => {
          this.blink = eyes.animate(
            [
              { transform: "scaleY(1)" },
              { transform: "scaleY(.22)" },
              { transform: "scaleY(.22)" },
              { transform: "scaleY(1)" }
            ],
            180
          );
          scheduleBlink();
        }, 3800 + Math.random() * 4200);
      };

      const watch = (event) => {
        if (!visible || motion.matches || event.pointerType === "touch" || performance.now() < attendingUntil) return;
        const rect = button.getBoundingClientRect();
        const dx = event.clientX - rect.left - rect.width / 2;
        const dy = event.clientY - rect.top - rect.height / 2;
        clearTimeout(this.gazeTimer);
        if (Math.hypot(dx, dy) > 320) return center();
        const x = Math.abs(dx) > 20 ? Math.sign(dx) : 0;
        const y = Math.abs(dy) > 52 ? Math.sign(dy) : 0;
        gaze.setAttribute("transform", \`translate(\${x} \${y})\`);
        this.gazeTimer = setTimeout(center, 3000);
      };

      document.addEventListener("pointermove", watch, options);
      document.documentElement.addEventListener("pointerleave", center, options);

      const stopGlance = () => {
        clearTimeout(this.glanceTimer);
        clearTimeout(this.gazeTimer);
        attendingUntil = 0;
        center();
      };

      crew?.addEventListener("shell-greet", (event) => {
        const friend = event.target;
        if (friend === this || !visible || motion.matches) return;
        const here = this.getBoundingClientRect();
        const there = friend.getBoundingClientRect();
        const dx = there.left + there.width / 2 - here.left - here.width / 2;
        const dy = there.top + there.height / 2 - here.top - here.height / 2;
        const distance = Math.hypot(dx, dy);
        if (distance > 280) return;
        stopGlance();
        const delay = 110 + 1.4 * distance;
        attendingUntil = performance.now() + delay + 900;
        this.glanceTimer = setTimeout(() => {
          gaze.setAttribute("transform", \`translate(\${Math.sign(dx)} \${Math.abs(dy) > 30 ? Math.sign(dy) : 0})\`);
          this.gazeTimer = setTimeout(center, 900);
        }, delay);
      }, options);

      button.addEventListener("click", () => {
        stopGlance();
        react(reactions[species] || reactions.can, durations[species] || 820);
        this.dispatchEvent(new Event("shell-greet", { bubbles: true }));
      }, options);

      let lastHover = -Infinity;
      let greeted = false;
      const heading = this.closest("h1,h2,h3");
      if (heading) {
        heading.addEventListener("pointerenter", (event) => {
          if (event.pointerType === "touch" || motion.matches || performance.now() - lastHover < 2600) return;
          lastHover = performance.now();
          react(reactions.folder, 560);
        }, options);
      }

      // Page-level events from the uploader, the lifetime list and the FAQ.
      document.addEventListener("shell-event", (event) => {
        if (!visible) return;
        const kind = event.detail;
        if (kind === "nod") react(reactions.dome, 620);
        else if (kind === "hop") react(reactions.can, 860);
      }, options);

      this.observer = new IntersectionObserver(([entry]) => {
        visible = entry.isIntersecting;
        clearTimeout(this.helloTimer);
        if (heading && !greeted && visible && !motion.matches) {
          this.helloTimer = setTimeout(() => {
            greeted = true;
            if (!this.pose || this.pose.playState !== "running") react(reactions.can, 860);
          }, 900);
        }
        if (!visible) stopGlance();
        scheduleBlink();
      });
      this.observer.observe(this);

      motion.addEventListener("change", () => {
        clearTimeout(this.helloTimer);
        stopPose();
        this.blink?.cancel();
        stopGlance();
        scheduleBlink();
      }, options);
    }
    disconnectedCallback() {
      cancelAnimationFrame(this.mountFrame);
      clearTimeout(this.mountTimer);
      this.controller?.abort();
      this.observer?.disconnect();
      this.pose?.cancel();
      this.blink?.cancel();
      for (const timer of [this.blinkTimer, this.faceTimer, this.gazeTimer, this.glanceTimer, this.helloTimer]) clearTimeout(timer);
      this.querySelector("[data-gaze]")?.removeAttribute("transform");
      this.removeAttribute("data-happy");
    }
  }

  customElements.define("shell-sprite", ShellSprite);
})();
</script>
</body>
</html>`
  );
}


/* ============================================================
   DASHBOARD
   ============================================================ */

function dashboardShell() {
  return (
    '<header class="bar"><a class="brand" href="/">' + BRAND_MARK + "content delivery</a>" +
    '<nav aria-label="main">' +
    '<a href="/docs">docs</a><a href="/">public drop</a>' +
    '<span class="dashbar-actions">' +
    '<button id="refresh" class="btn sm ghost" type="button" style="margin-left:8px">refresh</button>' +
    '<button id="logout" class="btn sm dng" type="button">log out</button>' +
    "</span></nav>" +
    '<details class="menu"><summary><span class="vh">menu</span><span class="br" aria-hidden="true"><span class="burger"><i></i><i></i><i></i></span></span></summary>' +
    '<nav aria-label="every page">' +
    '<a href="/docs">docs</a><a href="/">public drop</a>' +
    '<button type="button" id="refresh-m" class="mnav">refresh</button><button type="button" id="logout-m" class="mnav danger">log out</button>' +
    "</nav></details></header>"
  );
}

function dashboardPage() {
  const lifetimeOptions = [
    ["1h", "1 hour"],
    ["6h", "6 hours"],
    ["12h", "12 hours"],
    ["1d", "1 day"],
    ["3d", "3 days"],
    ["7d", "7 days"],
    ["30d", "30 days"],
    ["90d", "90 days"],
    ["never", "Never"],
  ]
    .map(
      (option) =>
        '<option value="' + option[0] + '"' +
        (option[0] === "7d" ? " selected" : "") +
        ">" + option[1] + "</option>"
    )
    .join("");

  return htmlPage(
    `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>dashboard &mdash; content delivery</title>
<meta name="description" content="Manage files in your Content Delivery bucket.">
<meta name="theme-color" content="#ffffff">
${HEAD}
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
${dashboardShell()}
<main id="main">
<div class="dash">

  <div class="stats">
    <div class="stat"><div class="k">files</div><div class="v" id="stat-files">&mdash;</div></div>
    <div class="stat"><div class="k">storage used</div><div class="v" id="stat-storage">&mdash;</div></div>
    <div class="stat"><div class="k">public</div><div class="v" id="stat-public">&mdash;</div></div>
    <div class="stat am"><div class="k">expired</div><div class="v" id="stat-expired">&mdash;</div></div>
  </div>

  <section class="up" aria-label="Upload">
    <div class="top">
      <div class="h">private upload <em>streams to R2, no size cap</em></div>
      <div class="h" style="font:400 12px/1.4 var(--m);color:var(--ink-3)">bucket: ${BUCKET_NAME} &middot; v${VERSION}</div>
    </div>
    <div class="row">
      <input id="file-input" type="file" aria-label="Choose a file">
      <label class="vh" for="lifetime">Lifetime</label>
      <select id="lifetime" aria-label="Lifetime">${lifetimeOptions}</select>
      <button id="upload-button" class="btn dark" type="button">upload</button>
    </div>
    <div id="progress" role="status"></div>
  </section>

  <section class="files" aria-label="Files">
    <div class="files-in">
      <div class="files-h">
        <div class="t">Files <em id="result-count">&mdash;</em></div>
        <button id="refresh-2" class="btn sm" type="button">refresh</button>
      </div>

      <div class="bulkbar" id="bulk">
        <span class="n" id="selected-text">0 selected</span>
        <div>
          <button id="clear-selection" class="btn sm" type="button">clear</button>
          <button id="bulk-delete" class="btn sm dng" type="button">delete selected</button>
        </div>
      </div>

      <div class="filters">
        <input id="search" type="search" placeholder="search by filename" aria-label="Search files">
        <select id="type-filter" aria-label="Filter by type">
          <option value="">all types</option>
          <option value="image/">images</option>
          <option value="video/">videos</option>
          <option value="audio/">audio</option>
          <option value="application/pdf">pdf</option>
          <option value="text/">text</option>
          <option value="application/zip">zip</option>
        </select>
        <select id="sort" aria-label="Sort by">
          <option value="uploaded">newest first</option>
          <option value="name">name</option>
          <option value="size">size</option>
        </select>
      </div>

      <div class="tablewrap">
        <table class="files-t">
          <thead>
            <tr>
              <th class="cb"><input id="select-all" type="checkbox" aria-label="Select all"></th>
              <th>file</th>
              <th>size</th>
              <th>uploaded</th>
              <th>expires</th>
              <th>actions</th>
            </tr>
          </thead>
          <tbody id="rows"></tbody>
        </table>
      </div>
    </div>
  </section>

</div>
</main>
<div class="toast" id="toast" role="status"></div>
<div class="modal" id="modal" role="dialog" aria-modal="true" aria-label="File information">
  <div class="card">
    <div class="mh">
      <span>File information</span>
      <button id="modal-close" class="ib" type="button" aria-label="Close">${icon("x", 16)}</button>
    </div>
    <div id="modal-body" class="kv"></div>
  </div>
</div>
<script>(function () {
  var files = [];
  var selected = {};
  var timer = null;

  var GLYPH = {
    img: '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="8.5" cy="9.5" r="1.6"/><path d="M21 16l-5-5-6 6"/>',
    vid: '<rect x="3" y="5" width="13" height="14" rx="2"/><path d="M16 10l5-3v10l-5-3z"/>',
    aud: '<path d="M4 10v4M8 7v10M12 4v16M16 8v8M20 11v2"/>',
    pdf: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>',
    zip: '<path d="M4 6h16v14H4z"/><path d="M12 6v6M10 12h4M12 15v3"/>',
    txt: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5M8 13h8M8 17h5"/>',
    bin: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>'
  };

  function glyph(type) {
    type = String(type || "").toLowerCase();
    if (type.indexOf("image/") === 0) return "img";
    if (type.indexOf("video/") === 0) return "vid";
    if (type.indexOf("audio/") === 0) return "aud";
    if (type.indexOf("pdf") > -1) return "pdf";
    if (type.indexOf("zip") > -1 || type.indexOf("compressed") > -1) return "zip";
    if (type.indexOf("json") > -1 || type.indexOf("text/") === 0) return "txt";
    return "bin";
  }

  function glyphSvg(type) {
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + GLYPH[glyph(type)] + "</svg>";
  }

  function esc(value) {
    var node = document.createElement("div");
    node.textContent = String(value == null ? "" : value);
    return node.innerHTML;
  }

  function fmtBytes(bytes) {
    bytes = Number(bytes) || 0;
    if (!bytes) return "0 B";
    var units = ["B", "KB", "MB", "GB", "TB", "PB"];
    var i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    return (bytes / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 1) + " " + units[i];
  }

  function fmtDate(value) {
    var d = new Date(value);
    if (isNaN(d)) return "—";
    return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
  }

  function relative(value) {
    var diff = new Date(value).getTime() - Date.now();
    if (diff <= 0) return "expired";
    var minutes = Math.floor(diff / 60000);
    if (minutes < 60) return "in " + Math.max(1, minutes) + "m";
    var hours = Math.floor(minutes / 60);
    if (hours < 24) return "in " + hours + "h";
    return "in " + Math.floor(hours / 24) + "d";
  }

  function ids() {
    return Object.keys(selected);
  }

  function toast(message, bad) {
    var node = document.getElementById("toast");
    node.textContent = message;
    node.className = "toast on" + (bad ? " bad" : "");
    clearTimeout(window.__toast);
    window.__toast = setTimeout(function () { node.className = "toast"; }, 3200);
  }

  function api(path, options) {
    return fetch(path, Object.assign({ credentials: "same-origin" }, options || {})).then(
      function (response) {
        if (response.status === 401) {
          location.href = "/";
          throw new Error("Session expired.");
        }
        return response;
      }
    );
  }

  function refreshAll() {
    return Promise.all([loadFiles(), loadStats()]);
  }

  function skeleton() {
    var rows = "";
    for (var i = 0; i < 5; i++) {
      rows += '<tr><td class="cb"></td>' +
        '<td><div style="height:13px;width:180px;border-radius:5px;background:var(--wash)"></div></td>' +
        '<td><div style="height:13px;width:52px;border-radius:5px;background:var(--wash)"></div></td>' +
        '<td><div style="height:13px;width:110px;border-radius:5px;background:var(--wash)"></div></td>' +
        '<td><div style="height:13px;width:56px;border-radius:5px;background:var(--wash)"></div></td>' +
        '<td><div style="height:13px;width:200px;border-radius:5px;background:var(--wash)"></div></td></tr>';
    }
    return rows;
  }

  function emptyRow(title, text) {
    return '<tr><td colspan="6"><div class="empty">' +
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 8l8-4 8 4v8l-8 4-8-4z"/><path d="M4 8l8 4 8-4M12 12v8"/></svg>' +
      "<b>" + title + "</b><p>" + text + "</p></div></td></tr>";
  }

  function loadFiles() {
    var body = document.getElementById("rows");
    body.innerHTML = skeleton();

    var params = new URLSearchParams({
      limit: "1000",
      sort: document.getElementById("sort").value,
      order: "desc"
    });

    var search = document.getElementById("search").value.trim();
    var type = document.getElementById("type-filter").value;
    if (search) params.set("search", search);
    if (type) params.set("type", type);

    return api("/api/files?" + params)
      .then(function (response) {
        return response.json().then(function (data) {
          if (!response.ok) throw new Error((data.error && data.error.message) || "Could not load files.");
          return data;
        });
      })
      .then(function (data) {
        files = data.data || [];
        renderFiles();
      })
      .catch(function (error) {
        body.innerHTML = emptyRow("Could not load files", esc(error.message));
      });
  }

  function renderFiles() {
    var body = document.getElementById("rows");
    document.getElementById("result-count").textContent =
      files.length + (files.length === 1 ? " file" : " files");

    if (!files.length) {
      body.innerHTML = emptyRow("Nothing here yet", "Upload your first file above and it shows up in this list.");
      updateBulk();
      return;
    }

    body.innerHTML = "";

    files.forEach(function (file) {
      var tr = document.createElement("tr");

      var expiry;
      if (!file.expires_at) {
        expiry = '<span class="pill never">never</span>';
      } else if (Date.parse(file.expires_at) <= Date.now()) {
        expiry = '<span class="pill dead">expired</span>';
      } else {
        expiry = '<span class="pill warn">' + relative(file.expires_at) + "</span>";
      }

      var badge = file.visibility === "public" ? '<span class="badge">public</span>' : "";

      tr.innerHTML =
        '<td class="cb"><input type="checkbox" data-select="' + esc(file.id) + '" ' +
        (selected[file.id] ? "checked" : "") + ' aria-label="Select file"></td>' +
        '<td><div class="fn"><div class="g">' + glyphSvg(file.content_type) + "</div>" +
        '<div class="meta"><div class="n" title="' + esc(file.name) + '">' + esc(file.name) + "</div>" +
        '<div class="ct">' + esc(file.content_type) + badge + "</div></div></div></td>" +
        '<td style="font-family:var(--m);font-size:12.5px;white-space:nowrap">' + fmtBytes(file.size) + "</td>" +
        '<td style="font-family:var(--m);font-size:12.5px;white-space:nowrap">' + fmtDate(file.uploaded_at) + "</td>" +
        "<td>" + expiry + "</td>" +
        '<td><div class="rowact">' +
        '<button class="mini" data-open="' + esc(file.id) + '">open</button>' +
        '<button class="mini" data-download="' + esc(file.id) + '">download</button>' +
        (file.public_url ? '<button class="mini" data-copy="' + esc(file.id) + '">copy link</button>' : "") +
        '<button class="mini" data-info="' + esc(file.id) + '">info</button>' +
        '<button class="mini dng" data-delete="' + esc(file.id) + '">delete</button>' +
        "</div></td>";

      body.appendChild(tr);
    });

    updateBulk();
  }

  function loadStats() {
    return api("/api/stats")
      .then(function (response) { return response.ok ? response.json() : null; })
      .then(function (data) {
        if (!data) return;
        document.getElementById("stat-files").textContent = data.files;
        document.getElementById("stat-storage").textContent = data.formatted_bytes;
        document.getElementById("stat-public").textContent = data.public_files || 0;
        document.getElementById("stat-expired").textContent = data.expired;
      })
      .catch(function () {});
  }

  /* ---------- upload ---------- */

  function upload() {
    var input = document.getElementById("file-input");
    var file = input.files[0];

    if (!file) {
      toast("Choose a file first.", true);
      return;
    }

    var progress = document.getElementById("progress");
    var button = document.getElementById("upload-button");
    var lifetime = document.getElementById("lifetime").value;

    button.disabled = true;
    progress.textContent = "uploading " + file.name + " (" + lifetime + ")…";

    var url = "/api/upload?" + new URLSearchParams({ filename: file.name, expires: lifetime });

    api(url, {
      method: "PUT",
      headers: { "Content-Type": file.type || "application/octet-stream" },
      body: file
    })
      .then(function (response) {
        return response.json().then(function (data) {
          if (!response.ok) throw new Error((data.error && data.error.message) || "Upload failed.");
          return data;
        });
      })
      .then(function () {
        progress.textContent = "uploaded " + file.name;
        toast("File uploaded.");
        input.value = "";
        return refreshAll();
      })
      .catch(function (error) {
        progress.textContent = "";
        toast(error.message, true);
      })
      .then(function () { button.disabled = false; });
  }

  /* ---------- row actions ---------- */

  function deleteFile(id) {
    var file = files.filter(function (item) { return item.id === id; })[0];
    if (!confirm("Delete " + ((file && file.name) || "this file") + " permanently?")) return;

    api("/api/files/" + encodeURIComponent(id), { method: "DELETE" })
      .then(function (response) {
        return response.json().then(function (data) {
          if (!response.ok) throw new Error((data.error && data.error.message) || "Delete failed.");
          return data;
        });
      })
      .then(function () {
        delete selected[id];
        toast("File deleted.");
        return refreshAll();
      })
      .catch(function (error) { toast(error.message, true); });
  }

  function copyPublic(id) {
    var file = files.filter(function (item) { return item.id === id; })[0];
    if (!file || !file.public_url) return;

    var url = location.origin + file.public_url;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(url).then(
        function () { toast("Link copied."); },
        function () { window.prompt("Copy this link", url); }
      );
    } else {
      window.prompt("Copy this link", url);
    }
  }

  /* ---------- bulk ---------- */

  function updateBulk() {
    var bar = document.getElementById("bulk");
    var count = ids().length;
    document.getElementById("selected-text").textContent = count + " selected";
    bar.classList.toggle("on", count > 0);
  }

  function bulkDelete() {
    var list = ids();
    if (!list.length) return;
    if (!confirm("Delete " + list.length + " selected files?")) return;

    api("/api/files", {
      method: "DELETE",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ids: list })
    })
      .then(function (response) {
        return response.json().then(function (data) {
          if (!response.ok) throw new Error((data.error && data.error.message) || "Bulk delete failed.");
          return data;
        });
      })
      .then(function (data) {
        selected = {};
        toast(data.deleted + " files deleted.");
        return refreshAll();
      })
      .catch(function (error) { toast(error.message, true); });
  }

  /* ---------- info modal ---------- */

  function cell(label, value, wide) {
    return "<div" + (wide ? ' class="wide"' : "") + ">" +
      '<div class="k">' + label + "</div>" +
      '<div class="v">' + value + "</div></div>";
  }

  function showInfo(id) {
    var file = files.filter(function (item) { return item.id === id; })[0];
    if (!file) return;

    document.getElementById("modal-body").innerHTML =
      cell("Name", esc(file.name)) +
      cell("Size", fmtBytes(file.size)) +
      cell("Content type", esc(file.content_type)) +
      cell("Visibility", esc(file.visibility || "private")) +
      cell("Uploaded", fmtDate(file.uploaded_at)) +
      cell("Expires", file.expires_at ? fmtDate(file.expires_at) : "Never") +
      cell("ID", esc(file.id), true) +
      cell("ETag", esc(file.etag || "—"), true) +
      cell("API URL", esc(location.origin + "/api/files/" + file.id), true) +
      (file.public_url ? cell("Public link", esc(location.origin + file.public_url), true) : "");

    document.getElementById("modal").classList.add("on");
  }

  function closeModal() {
    document.getElementById("modal").classList.remove("on");
  }

  /* ---------- wiring ---------- */

  document.getElementById("rows").addEventListener("click", function (event) {
    var button = event.target.closest("button");
    if (!button) return;
    var id;
    if ((id = button.getAttribute("data-open"))) window.open("/api/files/" + encodeURIComponent(id), "_blank");
    else if ((id = button.getAttribute("data-download"))) window.open("/api/files/" + encodeURIComponent(id) + "?download=1", "_blank");
    else if ((id = button.getAttribute("data-copy"))) copyPublic(id);
    else if ((id = button.getAttribute("data-info"))) showInfo(id);
    else if ((id = button.getAttribute("data-delete"))) deleteFile(id);
  });

  document.getElementById("rows").addEventListener("change", function (event) {
    var id = event.target.getAttribute("data-select");
    if (!id) return;
    if (event.target.checked) selected[id] = true;
    else delete selected[id];
    updateBulk();
  });

  document.getElementById("select-all").addEventListener("change", function () {
    if (this.checked) files.forEach(function (file) { selected[file.id] = true; });
    else selected = {};
    renderFiles();
  });

  document.getElementById("clear-selection").addEventListener("click", function () {
    selected = {};
    document.getElementById("select-all").checked = false;
    renderFiles();
  });

  document.getElementById("bulk-delete").addEventListener("click", bulkDelete);
  document.getElementById("upload-button").addEventListener("click", upload);
  function doLogout() {
    fetch("/auth/logout", { method: "POST", credentials: "same-origin" }).finally(function () {
      location.href = "/";
    });
  }

  document.getElementById("refresh").addEventListener("click", function () { refreshAll(); });
  document.getElementById("refresh-m").addEventListener("click", function () { refreshAll(); toast("Refreshed."); });
  document.getElementById("logout-m").addEventListener("click", doLogout);
  document.getElementById("refresh-2").addEventListener("click", function () { refreshAll(); });
  document.getElementById("sort").addEventListener("change", loadFiles);
  document.getElementById("type-filter").addEventListener("change", loadFiles);

  document.getElementById("search").addEventListener("input", function () {
    clearTimeout(timer);
    timer = setTimeout(loadFiles, 250);
  });

  document.getElementById("modal-close").addEventListener("click", closeModal);
  document.getElementById("modal").addEventListener("click", function (event) {
    if (event.target.id === "modal") closeModal();
  });

  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") closeModal();
  });

  document.getElementById("logout").addEventListener("click", doLogout);

  /* drop a file onto the input by dragging anywhere on the upload panel */
  (function () {
    var panel = document.querySelector(".up");
    var input = document.getElementById("file-input");
    if (!panel) return;
    ["dragenter", "dragover"].forEach(function (name) {
      panel.addEventListener(name, function (event) {
        event.preventDefault();
        panel.style.background = "var(--blue-t)";
      });
    });
    ["dragleave", "drop"].forEach(function (name) {
      panel.addEventListener(name, function (event) {
        event.preventDefault();
        panel.style.background = "";
        if (name === "drop" && event.dataTransfer.files.length) input.files = event.dataTransfer.files;
      });
    });
  })();

  refreshAll();
})();
</script>
</body>
</html>`
  );
}

