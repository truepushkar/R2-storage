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

const JK_STYLE = "/* ==========================================================================\r\n   content delivery — dusk-style system\r\n   white canvas, near-black ink, wash surfaces, pixel scenery\r\n   ========================================================================== */\r\n\r\n:root{\r\n  --bg:#ffffff;\r\n  --ink:#131316;\r\n  --ink-2:#44444d;\r\n  --ink-3:#55555f;\r\n  --text:#4b4b55;\r\n  --wash:#f5f5f3;\r\n  --wash-2:#eeeeeb;\r\n  --wash-3:#e6e6e2;\r\n  --line:#e9e9e6;\r\n  --line-2:#f1f1ee;\r\n\r\n  --blue:#2f7bf2;\r\n  --blue-d:#1f63d6;\r\n  --blue-t:#e2f3ff;\r\n  --lemon:#fff5bf;\r\n  --pink:#ffe7ef;\r\n  --lime:#eef8c6;\r\n  --lilac:#cdbcff;\r\n  --green:#1fb866;\r\n  --green-t:#e3f6ea;\r\n  --red:#d93a30;\r\n  --red-t:#ffe9e7;\r\n\r\n  --shadow-win:0 40px 90px -30px rgba(10,60,120,.55);\r\n  --shadow-card:0 18px 40px -16px rgba(0,0,0,.25);\r\n  --shadow-soft:0 24px 50px -30px rgba(10,60,120,.5);\r\n  --shadow-bar:0 1px 0 var(--line),0 10px 30px -18px rgba(19,19,22,.18);\r\n\r\n  --ease:cubic-bezier(.16,1,.3,1);\r\n  --ease-in:cubic-bezier(.5,0,.75,0);\r\n\r\n  --f:\"General Sans\",\"Segoe UI\",system-ui,-apple-system,sans-serif;\r\n  --m:\"Geist Mono\",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;\r\n  --px:\"Pixelify Sans\",\"Geist Mono\",ui-monospace,monospace;\r\n\r\n  --surface:#ffffff;\r\n  --on-ink:#ffffff;\r\n  --ink-hover:#26262c;\r\n  --win:#fcfcfc;\r\n  --win-bar:#f4f4f2;\r\n  --wash-hover:#f0f0ec;\r\n  --row-hover:#fbfbfa;\r\n  --life-bar:#d7ccf9;\r\n  --lime-ink:#3f6b00;\r\n  --pink-ink:#a3235c;\r\n  --lilac-ink:#3d2168;\r\n  --lemon-ink:#6b5600;\r\n  --num-ink:#8a5a00;\r\n  --kw-ink:#7a4bd0;\r\n  --note-ink:#123a63;\r\n  --red-t-2:#ffdcd8;\r\n  --placeholder:#8e8e96;\r\n  --sb:#d6d6d1;\r\n  --sb-h:#b9b9b3;\r\n  --sel:var(--lilac);\r\n  --sel-ink:#131316;\r\n  --tone-1:#c2ecfc;\r\n  --tone-2:#fff3a0;\r\n  --tone-3:#d0cefb;\r\n  --tone-4:#e2fb93;\r\n  --sky:#29a9f2;\r\n  --coast-ink:#0b2438;\r\n  --coast-btn:#0b2438;\r\n  --coast-btn-h:#123048;\r\n  --coast-on:#ffffff;\r\n  --coast-light:#ffffff;\r\n  --coast-light-h:#f2f7fa;\r\n  --coast-light-ink:#131316;\r\n\r\n  /* legacy aliases still referenced by client scripts */\r\n  --amber:var(--blue);\r\n  --amber-30:#bcd6ff;\r\n  --glass:#ffffff;\r\n  --glass-3:var(--wash-2);\r\n  --mute:var(--ink-3);\r\n  --bad:var(--red);\r\n\r\n  color-scheme:light;\r\n}\r\n\r\n*[hidden]{display:none!important}\r\n*,*::before,*::after{box-sizing:border-box}\r\nhtml{-webkit-text-size-adjust:100%;scroll-behavior:smooth;scroll-padding-top:88px;interpolate-size:allow-keywords;\r\n  scrollbar-color:var(--sb) transparent;accent-color:var(--blue);caret-color:var(--blue)}\r\n::-webkit-scrollbar{width:12px;height:12px}\r\n::-webkit-scrollbar-track{background:transparent}\r\n::-webkit-scrollbar-thumb{background:var(--sb);border-radius:999px;border:3px solid var(--bg)}\r\n::-webkit-scrollbar-thumb:hover{background:var(--sb-h)}\r\npre::-webkit-scrollbar-thumb,.tablewrap::-webkit-scrollbar-thumb{border-color:var(--wash)}\r\nbody{\r\n  margin:0;background:var(--bg);color:var(--ink);\r\n  font:500 16px/1.55 var(--f);letter-spacing:-.005em;\r\n  -webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility;\r\n  min-height:100vh;display:flex;flex-direction:column;\r\n  overflow-x:hidden;overflow-x:clip;\r\n  font-variant-numeric:tabular-nums;\r\n}\r\nmain{flex:1;min-width:0}\r\n::selection{background:var(--sel);color:var(--sel-ink)}\r\n:focus-visible{outline:2.5px solid var(--blue);outline-offset:3px;border-radius:6px}\r\na{color:inherit;text-decoration:none;text-underline-offset:.22em;text-decoration-thickness:1px}\r\np{margin:0}\r\nimg,svg{max-width:100%}\r\nh1,h2,h3,h4{margin:0;font-weight:500;letter-spacing:-.03em;line-height:1.05;text-wrap:balance}\r\nbutton{font:inherit;color:inherit}\r\n.skip{position:absolute;left:-9999px;top:8px;z-index:99;background:var(--ink);color:var(--on-ink);padding:10px 16px;border-radius:999px;font-weight:500}\r\n.skip:focus{left:12px}\r\n.vh{position:absolute;width:1px;height:1px;margin:-1px;padding:0;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}\r\n.mono{font-family:var(--m);font-variant-numeric:tabular-nums;letter-spacing:-.01em}\r\n.wrap{max-width:1208px;margin:0 auto;padding:0 24px;min-width:0}\r\n\r\n/* ---------- buttons ---------- */\r\n.btn{\r\n  display:inline-flex;align-items:center;justify-content:center;gap:9px;\r\n  min-height:44px;padding:0 20px;border:0;border-radius:999px;\r\n  background:var(--wash);color:var(--ink);font:500 15.5px/1 var(--f);letter-spacing:-.01em;\r\n  cursor:pointer;white-space:nowrap;\r\n  transition:background .18s ease,color .18s ease,transform .16s cubic-bezier(.2,.9,.3,1),box-shadow .18s ease;\r\n}\r\n.btn:hover{background:var(--wash-2)}\r\n.btn:active{transform:scale(.975)}\r\n.btn:disabled{opacity:.45;cursor:default;transform:none}\r\n.btn.dark{background:var(--ink);color:var(--on-ink)}\r\n.btn.dark:hover{background:var(--ink-hover)}\r\n.btn.blue{background:var(--blue);color:#fff}\r\n.btn.blue:hover{background:var(--blue-d)}\r\n.btn.sm{min-height:34px;padding:0 14px;font-size:14px}\r\n.btn.ghost{background:transparent;box-shadow:inset 0 0 0 1px var(--line)}\r\n.btn.ghost:hover{background:var(--wash)}\r\n.btn.dng{background:var(--red-t);color:var(--red)}\r\n.btn.dng:hover{background:var(--red-t-2)}\r\n.btn .ar{display:inline-block;transition:transform .2s ease}\r\n.btn:hover .ar{transform:translateX(3px)}\r\n.ib{\r\n  width:34px;height:34px;display:grid;place-items:center;border:0;border-radius:50%;\r\n  background:var(--wash);color:var(--ink-2);cursor:pointer;flex:none;\r\n  transition:background .16s ease,color .16s ease;\r\n}\r\n.ib:hover{background:var(--wash-3);color:var(--ink)}\r\n.ib svg{width:16px;height:16px}\r\n\r\n/* ---------- header ---------- */\r\nheader.bar{\r\n  width:100%;margin:0;padding:14px max(24px,calc((100% - 1192px) / 2));display:flex;align-items:center;gap:16px;\r\n  position:sticky;top:0;z-index:60;background:var(--bg);\r\n  transition:box-shadow .3s var(--ease),padding .3s var(--ease);\r\n}\r\nheader.bar.scrolled{box-shadow:var(--shadow-bar)}\r\n.brand .mk{transition:transform .5s var(--ease)}\r\n.brand:hover .mk{transform:rotate(-8deg) scale(1.06)}\r\n.brand{display:inline-flex;align-items:center;gap:8px;font:500 17px/1.55 var(--f);letter-spacing:-.02em;white-space:nowrap}\r\n.brand .mk{width:28px;height:28px;display:block;flex:none;border-radius:8px;overflow:hidden}\r\n.bar nav{display:flex;align-items:center;gap:2px;margin-left:auto}\r\n.bar nav a{display:inline-block;padding:8px 12px;border-radius:999px;font:500 15px/1.55 var(--f);letter-spacing:-.01em;color:var(--ink-2);transition:background .18s ease,color .18s ease}\r\n.bar nav a:hover{color:var(--ink)}\r\n.bar nav a:hover{background:var(--wash)}\r\n.bar nav a.on{background:var(--wash);color:var(--ink)}\r\n.bar nav a.cta{margin-left:8px;padding:9px 16px;background:var(--ink);color:var(--on-ink);border-radius:999px;transition:background .18s ease}\r\n.bar nav a.cta:hover{background:var(--ink-hover)}\r\ndetails.menu{display:none;position:relative;margin-left:6px}\r\ndetails.menu>summary{\r\n  list-style:none;width:44px;height:44px;border-radius:50%;background:var(--wash);\r\n  display:grid;place-items:center;cursor:pointer;\r\n}\r\ndetails.menu>summary::-webkit-details-marker{display:none}\r\n.burger{position:relative;display:block;width:16px;height:12px}\r\n.burger i{position:absolute;left:0;width:16px;height:1.8px;border-radius:1px;background:var(--ink);transition:transform .2s ease,opacity .2s ease}\r\n.burger i:nth-child(1){top:0}\r\n.burger i:nth-child(2){top:5.1px}\r\n.burger i:nth-child(3){top:10.2px}\r\ndetails.menu[open] .burger i:nth-child(1){transform:translateY(5.1px) rotate(45deg)}\r\ndetails.menu[open] .burger i:nth-child(2){opacity:0;transform:scaleX(.4)}\r\ndetails.menu[open] .burger i:nth-child(3){transform:translateY(-5.1px) rotate(-45deg)}\r\ndetails.menu>nav{\r\n  position:absolute;right:0;top:calc(100% + 12px);width:236px;\r\n  display:grid;gap:2px;padding:8px;background:var(--surface);border-radius:22px;\r\n  box-shadow:var(--shadow-card);z-index:80;\r\n}\r\ndetails.menu>nav a,details.menu>nav button.mnav{display:flex;align-items:center;min-height:48px;padding:0 14px;border:0;border-radius:14px;font-size:17px;color:var(--ink);background:transparent;text-align:left;width:100%;cursor:pointer;font-family:inherit}\r\ndetails.menu>nav button.mnav.danger{color:var(--red)}\r\ndetails.menu>nav button.mnav:hover{background:var(--wash)}\r\ndetails.menu>nav a:hover,details.menu>nav a:focus-visible{background:var(--wash)}\r\ndetails.menu>nav a.cta{margin:4px 0 0;justify-content:center;background:var(--ink);color:var(--on-ink)}\r\n\r\n/* ---------- hero ---------- */\r\n.hero{padding:68px 24px 0;text-align:center;position:relative}\r\n.avail{\r\n  display:inline-flex;align-items:center;gap:10px;padding:9px 16px;border-radius:999px;\r\n  background:var(--wash);font-size:14px;line-height:1;color:var(--ink);\r\n}\r\n.avail b{font-weight:500;display:inline-flex;align-items:center;gap:6px;color:var(--ink-3)}\r\n.avail .dot{width:5px;height:5px;border-radius:50%;background:var(--green);flex:none}\r\n.avail i{width:3px;height:3px;border-radius:50%;background:var(--ink-3);flex:none}\r\n.avail span{display:inline-flex;align-items:center;gap:6px;color:var(--ink-3)}\r\n.avail span em{font-style:normal;color:var(--ink)}\r\n.hero h1{\r\n  margin:30px auto 0;max-width:1100px;\r\n  font-size:clamp(46px,7.4vw,106px);font-weight:500;line-height:.95;letter-spacing:-.05em;\r\n  color:var(--ink);\r\n}\r\n.hero h1 em{font-style:normal;color:var(--ink)}\r\nhero-sprite,shell-sprite{display:inline-block;width:var(--sprite-size,56px);height:var(--sprite-size,56px);vertical-align:-.11em;color:var(--sprite-ink,#2f7bf2);line-height:0;margin:0 .02em;flex:none}\r\nshell-sprite button{display:block;width:100%;height:100%;padding:0;border:0;background:transparent;color:inherit;cursor:pointer;touch-action:manipulation}\r\nshell-sprite button:focus-visible{outline:2.5px solid var(--blue);outline-offset:4px;border-radius:10px}\r\nshell-sprite svg{display:block;width:100%;height:100%;overflow:visible}\r\nshell-sprite [data-body],shell-sprite [data-eyes]{transform-box:fill-box;transform-origin:center}\r\nshell-sprite [data-body]{transform-origin:center bottom}\r\nshell-sprite[data-happy] [data-eyes]{transform:scaleY(.42)}\r\nh1 shell-sprite{--sprite-size:max(.8em,44px)}\r\n.lede{\r\n  margin:22px auto 0;max-width:640px;font-size:17.5px;line-height:1.62;color:var(--text);letter-spacing:-.01em;\r\n}\r\n.lede .ms{display:inline-flex;align-items:center;gap:5px;padding:1px 8px 1px 7px;margin:0 1px;border-radius:7px;background:var(--wash-hover);font-size:15px;font-weight:500;line-height:1.5;color:var(--ink);white-space:nowrap;vertical-align:1px}\r\n.lede .ms svg{width:15px;height:15px;flex:none}\r\n.actions{display:flex;flex-wrap:wrap;justify-content:center;gap:10px;margin:30px auto 0}\r\n.actions .btn{min-height:48px;padding:0 22px;font-size:16px}\r\n.hint{margin:18px auto 0;font-size:14px;color:var(--ink-2)}\r\n\r\n/* ---------- stage / window ---------- */\r\n.stage-wrap{max-width:1388px;margin:52px auto 0;padding:0 24px}\r\n.stage{\r\n  position:relative;border-radius:28px;overflow:hidden;padding:58px 32px 72px;\r\n  background:var(--sky);isolation:isolate;\r\n}\r\n.stage .sky{position:absolute;inset:0;width:100%;height:100%;z-index:0}\r\n.stage-in{position:relative;z-index:2}\r\n.win-wrap{position:relative}\r\n.peek{\r\n  position:absolute;right:11%;bottom:calc(100% - 22px);z-index:1;display:flex;align-items:flex-end;gap:10px;pointer-events:none;\r\n}\r\n.peek shell-sprite{pointer-events:auto;--sprite-size:clamp(34px,3.7vw,48px)}\r\n.peek shell-sprite svg{filter:drop-shadow(0 1px 0 rgba(10,60,120,.10))}\r\n.win{\r\n  position:relative;z-index:2;background:var(--win);border-radius:16px;overflow:hidden;\r\n  box-shadow:var(--shadow-win);\r\n}\r\n.win-bar{\r\n  display:flex;align-items:center;gap:12px;padding:0 14px;height:40px;background:var(--win-bar);\r\n  border-bottom:1px solid var(--line);position:relative;\r\n}\r\n.lights{display:flex;gap:8px;flex:none}\r\n.lights i{width:12px;height:12px;border-radius:50%;display:block}\r\n.lights i:nth-child(1){background:#ff5f57}\r\n.lights i:nth-child(2){background:#febc2e}\r\n.lights i:nth-child(3){background:#28c840}\r\n.win-title{position:absolute;left:50%;transform:translateX(-50%);font:500 13px/1 var(--f);color:var(--ink-2);letter-spacing:-.01em;white-space:nowrap}\r\n.win-note{margin-left:auto;font:400 12px/1 var(--m);color:var(--ink-3);white-space:nowrap}\r\n.win-body{padding:20px}\r\n.dropzone{\r\n  position:relative;border-radius:20px;background:var(--wash);\r\n  padding:34px 26px;display:grid;grid-template-columns:auto minmax(0,1fr) auto;align-items:center;gap:22px;\r\n  cursor:pointer;transition:background .18s ease,box-shadow .18s ease;\r\n}\r\n.dropzone:hover{background:var(--wash-hover)}\r\n.dropzone.over{background:var(--blue-t);box-shadow:inset 0 0 0 2px var(--blue)}\r\n.dropzone input{position:absolute;inset:0;width:100%;height:100%;opacity:0;cursor:pointer}\r\n.dz-icon{width:52px;height:52px;border-radius:16px;background:var(--surface);display:grid;place-items:center;color:var(--blue);flex:none;box-shadow:0 1px 0 rgba(0,0,0,.04)}\r\n.dz-icon svg{width:24px;height:24px}\r\n.dz-say{min-width:0}\r\n.dz-say b{display:block;font-size:19px;font-weight:500;letter-spacing:-.02em;color:var(--ink)}\r\n.dz-say em{display:block;font-style:normal;font-size:14.5px;color:var(--ink-3);margin-top:3px}\r\n.dz-go{white-space:nowrap}\r\n.facts{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}\r\n.facts span{\r\n  display:inline-flex;align-items:center;gap:6px;padding:6px 12px;border-radius:999px;\r\n  background:var(--surface);box-shadow:inset 0 0 0 1px var(--line);\r\n  font-size:13px;color:var(--ink-3);white-space:nowrap;\r\n}\r\n.facts b{font-weight:500;color:var(--ink)}\r\n.facts svg{width:13px;height:13px;flex:none;color:var(--blue)}\r\n\r\n/* queue + saved links */\r\n.queue{display:grid;gap:8px;margin-top:12px}\r\n.q{\r\n  display:grid;grid-template-columns:minmax(0,1fr) auto;gap:12px;align-items:center;\r\n  padding:12px 14px;border-radius:14px;background:var(--wash);\r\n  animation:rise .34s cubic-bezier(.16,1,.3,1) both;\r\n}\r\n.q .nm{font-size:14.5px;font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\r\n.q .sub{font-size:12.5px;color:var(--ink-3);margin-top:3px;display:flex;gap:10px;align-items:center}\r\n.q .meter{width:110px;height:3px;border-radius:2px;background:var(--wash-3);overflow:hidden}\r\n.q .meter i{display:block;height:100%;width:100%;background:var(--blue);transform:scaleX(0);transform-origin:left;transition:transform .3s var(--ease)}\r\n.q .err{grid-column:1/-1;color:var(--red);font-size:12.5px;margin-top:2px}\r\n.q.failed{background:var(--red-t)}\r\n@keyframes rise{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}\r\n\r\n.links-panel{margin-top:14px;border-radius:18px;background:var(--surface);box-shadow:inset 0 0 0 1px var(--line);overflow:hidden}\r\n.links-head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 16px;border-bottom:1px solid var(--line-2)}\r\n.links-head b{font-size:14px;font-weight:500}\r\n.links-head em{display:block;font-style:normal;font-size:12px;color:var(--ink-3);margin-top:1px}\r\n.slip{display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:12px;padding:12px 16px;border-top:1px solid var(--line-2);animation:rise .34s cubic-bezier(.16,1,.3,1) both}\r\n.slip:first-child{border-top:0}\r\n.slip .nm{font-size:14.5px;font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\r\n.slip .sub{font-size:12px;color:var(--ink-3);margin-top:2px;font-family:var(--m)}\r\n.slip .sub b{color:var(--blue);font-weight:400}\r\n.acts{display:flex;gap:6px;flex:none}\r\n.acts .ib{background:var(--wash)}\r\n.acts .ib:hover{background:var(--blue-t);color:var(--blue-d)}\r\n\r\n/* ---------- compatibility rail ---------- */\r\n.rail{max-width:1208px;margin:44px auto 0;padding:0 24px;display:flex;flex-wrap:wrap;gap:16px 40px;align-items:center}\r\n.rail>p{font-size:15.5px;color:var(--ink);flex:none}\r\n.rail ul{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:12px 26px;flex:1;min-width:0}\r\n.rail li{display:flex;align-items:center;gap:8px;font:400 14.5px/1 var(--m);color:var(--ink-2)}\r\n.rail li .v{font-size:12px;font-weight:500;padding:3px 6px;border-radius:6px;background:var(--wash);color:var(--ink-2)}\r\n.rail li .v.put{background:var(--blue-t);color:var(--blue-d)}\r\n.rail li .v.get{background:var(--lime);color:var(--lime-ink)}\r\n.rail li .v.del{background:var(--pink);color:var(--pink-ink)}\r\n\r\n/* ---------- sections ---------- */\r\n.sec{max-width:1208px;margin:150px auto 0;padding:0 24px;min-width:0}\r\n.sec-head{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,.72fr);gap:64px;align-items:start}\r\n.sec-head h2{font-size:clamp(32px,4.2vw,56px);font-weight:500;letter-spacing:-.035em;line-height:1.02}\r\n.sec-head>p{padding-top:10px;font-size:19px;line-height:1.5;color:var(--text);max-width:46ch}\r\n.sec-head.single{display:block;max-width:760px}\r\n.sec-head.single p{margin-top:18px;padding-top:0}\r\n\r\n/* statement */\r\n.statement{max-width:1208px;margin:150px auto 0;padding:0 24px}\r\n.statement p{\r\n  font-size:clamp(28px,4.4vw,56px);line-height:1.12;letter-spacing:-.035em;font-weight:500;\r\n  max-width:21.5em;color:var(--ink);text-wrap:balance;\r\n}\r\n.statement .stk{display:inline-block;height:1em;width:auto;vertical-align:-.08em}\r\n.statement .stk.clk{transform:rotate(-6deg)}\r\n.statement .stk.cld{transform:rotate(5deg);vertical-align:-.13em}\r\n\r\n/* lifetime */\r\n.life-grid{display:grid;grid-template-columns:minmax(0,.78fr) minmax(0,1.22fr);gap:16px;margin-top:48px;align-items:stretch}\r\n.card{background:var(--wash);border-radius:28px;padding:30px;min-width:0}\r\n.card.tight{padding:26px}\r\n.card h3{font-size:24px;font-weight:500;letter-spacing:-.025em}\r\n.card .sub{margin-top:8px;font-size:15.5px;color:var(--text);line-height:1.5}\r\n.locked{display:flex;flex-direction:column;gap:18px}\r\n.locked .big{display:flex;align-items:baseline;gap:12px}\r\n.locked .big b{font-size:64px;line-height:.9;font-weight:500;letter-spacing:-.04em;color:var(--ink)}\r\n.locked .big span{font:400 13px/1.4 var(--m);color:var(--ink-3)}\r\n.locked .lock-tag{\r\n  display:inline-flex;align-items:center;gap:7px;align-self:flex-start;padding:7px 12px;border-radius:999px;\r\n  background:var(--surface);font:400 11.5px/1 var(--m);letter-spacing:.1em;text-transform:uppercase;color:var(--ink-2);\r\n}\r\n.locked .lock-tag svg{width:13px;height:13px;color:var(--blue)}\r\n.locked .note{font-size:14px;color:var(--ink-3);line-height:1.55}\r\n.locked .note b{color:var(--ink);font-weight:500}\r\n\r\n.life-list{display:grid;gap:3px;margin-top:14px}\r\n.life{\r\n  display:grid;grid-template-columns:44px minmax(0,1fr) minmax(0,140px);\r\n  align-items:center;column-gap:12px;\r\n  width:100%;min-height:34px;text-align:left;padding:6px 12px;border:0;border-radius:10px;background:var(--surface);\r\n  cursor:pointer;transition:background .16s ease,box-shadow .16s ease;\r\n}\r\n.life:hover{background:var(--row-hover)}\r\n.life .t{grid-column:1;font:500 13.5px/1 var(--m);color:var(--ink);letter-spacing:-.01em}\r\n.life .bar{grid-column:2;position:relative;height:12px;display:flex;align-items:center}\r\n.life .bar:before{\r\n  content:\"\";position:absolute;left:0;right:0;top:50%;height:2px;border-radius:2px;\r\n  background:var(--wash-2);transform:translateY(-50%);\r\n}\r\n.life .bar i{position:relative;height:7px;border-radius:2px;background:var(--life-bar);min-width:5px;transition:background .16s ease,height .16s ease}\r\n.life .d{grid-column:3;font-size:11.5px;line-height:1.2;color:var(--ink-3);text-align:right;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\r\n.life[aria-pressed=\"true\"]{background:var(--surface);box-shadow:inset 0 0 0 2px var(--ink)}\r\n.life[aria-pressed=\"true\"] .bar i{background:var(--blue);height:10px}\r\n.life[aria-pressed=\"true\"] .t{color:var(--ink)}\r\n.life[aria-pressed=\"true\"] .d{color:var(--ink-2)}\r\n.readout{\r\n  display:flex;flex-wrap:wrap;align-items:baseline;gap:8px 16px;margin-top:18px;padding-top:16px;\r\n  border-top:1px solid var(--line);font-size:14px;color:var(--ink-2);\r\n}\r\n.readout b{font-family:var(--m);font-weight:400;color:var(--ink);font-variant-numeric:tabular-nums}\r\n.readout .sep{width:1px;height:12px;background:var(--line);align-self:center}\r\n\r\n/* four moments */\r\n.moments{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-top:48px}\r\n.moment{\r\n  display:flex;flex-direction:column;background:var(--wash);border-radius:28px;padding:30px;min-width:0;\r\n}\r\n.moment h3{font-size:22px;font-weight:500;letter-spacing:-.025em}\r\n.moment p{margin-top:8px;font-size:16px;line-height:1.5;color:var(--text);max-width:34ch}\r\n.fig{\r\n  margin:auto 0 0;padding:16px;background:var(--surface);border-radius:20px;min-height:186px;\r\n  display:flex;flex-direction:column;justify-content:center;gap:10px;\r\n}\r\n.fig.hang{margin-top:18px}\r\n.fig .cap{font:400 11px/1 var(--m);letter-spacing:.12em;text-transform:uppercase;color:var(--ink-3)}\r\n.fig .row{display:flex;align-items:center;gap:10px}\r\n.fig .pillrow{display:flex;gap:6px;flex-wrap:wrap}\r\n.fig .tagx{display:inline-flex;align-items:center;gap:5px;padding:5px 9px;border-radius:999px;background:var(--wash);font-size:12px;color:var(--ink-2)}\r\n.fig .tagx.on{background:var(--blue-t);color:var(--blue-d)}\r\n\r\n/* paste figure */\r\n.fig .paste{\r\n  border-radius:14px;background:var(--wash);padding:16px;display:grid;gap:6px;text-align:center;\r\n}\r\n.fig .paste b{font-size:15px;font-weight:500}\r\n.fig .paste span{font-size:12.5px;color:var(--ink-3)}\r\n.fig .paste kbd{\r\n  justify-self:center;font:400 11.5px/1 var(--m);padding:5px 8px;border-radius:6px;background:var(--surface);color:var(--ink-2);\r\n  box-shadow:0 1px 0 var(--line);\r\n}\r\n\r\n/* link figure */\r\n.fig .linkrow{\r\n  display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:8px;\r\n  padding:9px 9px 9px 12px;border-radius:12px;background:var(--wash);\r\n}\r\n.fig .linkrow code{font:400 13px/1 var(--m);color:var(--ink);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\r\n.fig .linkrow .cc{font:400 11.5px/1 var(--f);padding:7px 10px;border-radius:999px;background:var(--surface);box-shadow:inset 0 0 0 1px var(--line)}\r\n.fig .tiny{font:400 11px/1 var(--m);color:var(--ink-3);letter-spacing:.02em}\r\n\r\n/* range figure */\r\n.fig .track{position:relative;height:8px;border-radius:3px;background:var(--wash-2);overflow:hidden}\r\n.fig .track i{position:absolute;top:0;bottom:0;left:0;width:34%;background:var(--blue);border-radius:3px}\r\n.fig .track u{position:absolute;top:0;bottom:0;left:34%;width:12%;background:var(--lilac)}\r\n.fig .seeks{display:flex;justify-content:space-between;font:400 11px/1 var(--m);color:var(--ink-3)}\r\n.fig .bytes{display:flex;gap:6px}\r\n.fig .bytes span{font:400 11px/1 var(--m);padding:5px 7px;border-radius:6px;background:var(--wash);color:var(--ink-2)}\r\n.fig .bytes span.on{background:var(--lime);color:var(--lime-ink)}\r\n\r\n/* bulk figure */\r\n.fig .brow{display:grid;grid-template-columns:16px minmax(0,1fr) auto;align-items:center;gap:9px;padding:6px 0;border-bottom:1px solid var(--line-2);font-size:13px}\r\n.fig .brow:last-child{border-bottom:0}\r\n.fig .brow i{width:15px;height:15px;border-radius:4px;box-shadow:inset 0 0 0 1.5px var(--line);display:block}\r\n.fig .brow.on i{background:var(--blue);box-shadow:none;position:relative}\r\n.fig .brow.on i:after{content:\"\";position:absolute;left:4px;top:3px;width:5px;height:8px;border:2px solid #fff;border-top:0;border-left:0;transform:rotate(42deg)}\r\n.fig .brow b{font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\r\n.fig .brow span{font:400 11.5px/1 var(--m);color:var(--ink-3)}\r\n.fig .bulkbar{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-top:6px;padding:8px 10px;border-radius:10px;background:var(--lemon);font-size:12px}\r\n.fig .bulkbar em{font-style:normal;font-weight:500}\r\n\r\n/* ---------- api panel ---------- */\r\n.api-shell{\r\n  margin-top:48px;background:var(--wash);border-radius:28px;padding:10px;min-width:0;\r\n}\r\n.api{background:var(--surface);border-radius:20px;overflow:hidden;min-width:0}\r\n.tabs{display:flex;gap:4px;overflow-x:auto;padding:8px;border-bottom:1px solid var(--line-2);scrollbar-width:none}\r\n.tabs::-webkit-scrollbar{display:none}\r\n.tab{\r\n  display:inline-flex;align-items:center;gap:9px;padding:9px 14px;border:0;border-radius:999px;\r\n  background:transparent;color:var(--ink-2);font:400 13px/1 var(--m);cursor:pointer;white-space:nowrap;\r\n  transition:background .16s ease,color .16s ease;\r\n}\r\n.tab .v{font:500 10px/1 var(--m);letter-spacing:.08em;padding:3px 5px;border-radius:5px;background:var(--wash);color:var(--ink-2)}\r\n.tab .v.put{background:var(--blue-t);color:var(--blue-d)}\r\n.tab .v.get{background:var(--lime);color:var(--lime-ink)}\r\n.tab .v.del{background:var(--pink);color:var(--pink-ink)}\r\n.tab:hover{background:var(--wash)}\r\n.tab[aria-selected=\"true\"]{background:var(--ink);color:var(--on-ink)}\r\n.tab[aria-selected=\"true\"] .v{background:color-mix(in srgb,var(--on-ink) 16%,transparent);color:var(--on-ink)}\r\n.pane{padding:20px;display:grid;gap:16px;min-width:0}\r\n.pane>*{min-width:0}\r\n.req{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:16px;min-width:0}\r\n.req>div{min-width:0}\r\n.lbl{font:400 11px/1 var(--m);letter-spacing:.12em;text-transform:uppercase;color:var(--ink-3);margin-bottom:8px;display:flex;align-items:center;justify-content:space-between;gap:8px}\r\npre{\r\n  margin:0;padding:16px;border-radius:14px;background:var(--wash);overflow-x:auto;\r\n  font:13px/1.7 var(--m);color:var(--ink-2);tab-size:2;position:relative;\r\n}\r\npre .a{color:var(--blue-d)}\r\npre .s{color:var(--ink)}\r\npre .n{color:var(--num-ink)}\r\npre .k{color:var(--kw-ink)}\r\n.cp{\r\n  font:400 10.5px/1 var(--f);padding:5px 9px;border-radius:999px;background:var(--surface);color:var(--ink-2);\r\n  border:0;box-shadow:inset 0 0 0 1px var(--line);cursor:pointer;letter-spacing:0;text-transform:none;\r\n}\r\n.cp:hover{color:var(--ink);box-shadow:inset 0 0 0 1px var(--wash-3)}\r\n\r\n/* ---------- masked word ---------- */\r\n.mask-sec{max-width:1208px;margin:150px auto 0;padding:0 24px;text-align:center}\r\n.mask-sec h2{font-size:clamp(26px,3.2vw,40px);font-weight:500;letter-spacing:-.03em;max-width:22ch;margin:0 auto}\r\n.mask-word{display:block;width:100%;max-width:860px;height:auto;margin:26px auto 0}\r\n.mask-facts{display:flex;flex-wrap:wrap;justify-content:center;gap:12px 28px;margin-top:26px;font-size:15px;color:var(--ink-2)}\r\n.mask-facts span{display:inline-flex;align-items:center;gap:7px}\r\n.mask-facts span:before{content:\"\";width:6px;height:6px;border-radius:2px;background:var(--blue);display:block}\r\n\r\n/* ---------- steps ---------- */\r\n.steps{list-style:none;margin:48px 0 0;padding:0;display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px}\r\n.step{\r\n  display:flex;flex-direction:column;gap:10px;background:var(--wash);border-radius:16px;\r\n  padding:22px 22px 34px;min-width:0;position:relative;\r\n  clip-path:polygon(0 0,calc(100% - 16px) 0,100% 16px,100% 100%,0 100%);\r\n  box-shadow:0 -8px 0 0 var(--tone) inset;\r\n}\r\n.step:nth-child(1){--tone:var(--tone-1)}\r\n.step:nth-child(2){--tone:var(--tone-2)}\r\n.step:nth-child(3){--tone:var(--tone-3)}\r\n.step:nth-child(4){--tone:var(--tone-4)}\r\n.step .n{font:500 46px/1 var(--f);letter-spacing:-.04em;color:var(--ink)}\r\n.step h3{font-size:19px;font-weight:600;letter-spacing:-.02em}\r\n.step p{font-size:15.5px;line-height:1.5;color:var(--ink-3)}\r\n.step code{font:400 13px/1 var(--m);color:var(--blue-d)}\r\n\r\n/* ---------- faq ---------- */\r\n.faq{display:grid;grid-template-columns:minmax(0,5fr) minmax(0,7fr);gap:48px;align-items:start;margin-top:0}\r\n.faq-side h2{font-size:clamp(32px,4vw,56px);font-weight:500;letter-spacing:-.035em}\r\n.faq-side p{margin-top:20px;font-size:17px;color:var(--text);max-width:34ch}\r\n.faq-side shell-sprite{--sprite-size:112px;display:block;margin-top:34px}\r\n.qs{display:grid;gap:8px}\r\n.qs details{background:var(--wash);border-radius:24px;transition:background .16s ease}\r\n.qs details[open]{background:var(--wash-2)}\r\n.qs summary{\r\n  display:flex;align-items:center;justify-content:space-between;gap:16px;cursor:pointer;\r\n  padding:18px 16px 18px 26px;border-radius:24px;list-style:none;\r\n  font-size:18.5px;font-weight:500;letter-spacing:-.02em;color:var(--ink);\r\n}\r\n.qs summary::-webkit-details-marker{display:none}\r\n.qs summary:focus-visible{outline:2.5px solid var(--blue);outline-offset:-2px}\r\n.qs .plus{\r\n  width:34px;height:34px;border-radius:50%;background:var(--surface);display:grid;place-items:center;flex:none;\r\n  transition:transform .18s ease;\r\n}\r\n.qs .plus:before,.qs .plus:after{content:\"\";position:absolute;background:var(--ink);border-radius:1px}\r\n.qs .plus{position:relative}\r\n.qs .plus:before{width:13px;height:1.8px}\r\n.qs .plus:after{width:1.8px;height:13px;transition:transform .18s ease,opacity .18s ease}\r\n.qs details[open] .plus{transform:rotate(45deg)}\r\n.qs details[open] .plus:after{opacity:1}\r\n.qs .a{padding:0 70px 24px 26px;font-size:16px;line-height:1.55;color:var(--text);max-width:56ch}\r\n.qs .a code{font:400 13.5px/1 var(--m);color:var(--ink);background:var(--surface);padding:2px 6px;border-radius:5px}\r\n\r\n/* ---------- sign-in ---------- */\r\n.signin{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,.86fr);gap:16px;margin-top:48px;align-items:stretch}\r\n.signin .copy{background:var(--wash);border-radius:28px;padding:34px;display:flex;flex-direction:column;justify-content:center}\r\n.signin .copy h3{font-size:26px;font-weight:500;letter-spacing:-.025em}\r\n.signin .copy p{margin-top:10px;font-size:16px;color:var(--text);max-width:38ch}\r\n.signin .copy ul{list-style:none;padding:0;margin:22px 0 0;display:grid;gap:10px}\r\n.signin .copy li{display:flex;align-items:center;gap:10px;font-size:15px;color:var(--ink-2)}\r\n.signin .copy li:before{content:\"\";width:7px;height:7px;border-radius:2px;background:var(--lilac);flex:none}\r\n.signin .copy li:nth-child(2):before{background:var(--blue-t)}\r\n.signin .copy li:nth-child(3):before{background:var(--lemon)}\r\n.signin .copy li:nth-child(4):before{background:var(--lime)}\r\n.form-card{background:var(--surface);border-radius:28px;box-shadow:inset 0 0 0 1px var(--line);padding:30px;display:flex;flex-direction:column;justify-content:center}\r\n.form-card h3{font-size:21px;font-weight:500;letter-spacing:-.02em}\r\n.form-card .help{margin-top:6px;font-size:14px;color:var(--ink-3)}\r\n.form-card .help code{font:400 12.5px/1 var(--m);color:var(--blue-d);background:var(--blue-t);padding:2px 6px;border-radius:5px}\r\n.fld{margin-top:20px}\r\n.fld>label{display:block;font-size:13px;font-weight:500;color:var(--ink-2);margin-bottom:7px}\r\n.inp{display:flex;gap:8px;align-items:center;position:relative}\r\ninput[type=password],input[type=text],input[type=search],select{\r\n  width:100%;min-width:0;height:48px;padding:0 14px;border:0;border-radius:14px;\r\n  background:var(--wash);color:var(--ink);font:400 15px/1 var(--m);\r\n  box-shadow:inset 0 0 0 1px transparent;transition:background .16s ease,box-shadow .16s ease;\r\n}\r\ninput[type=password]:focus,input[type=text]:focus,input[type=search]:focus,select:focus{\r\n  outline:none;background:var(--surface);box-shadow:inset 0 0 0 2px var(--blue);\r\n}\r\ninput::placeholder{color:var(--placeholder)}\r\n.inp .ib{position:absolute;right:4px;background:transparent}\r\n.inp .ib:hover{background:var(--wash)}\r\n.inp input{padding-right:48px}\r\n.err{display:none;margin-top:12px;padding:10px 12px;border-radius:12px;background:var(--red-t);color:var(--red);font-size:13.5px}\r\n.err.on{display:block}\r\n\r\n/* ---------- closing scene ---------- */\r\n.close{\r\n  position:relative;margin:150px auto 0;max-width:1440px;min-height:520px;border-radius:32px;overflow:hidden;\r\n  display:grid;place-items:center;padding:70px 24px 96px;text-align:center;background:var(--sky);isolation:isolate;\r\n}\r\n.close .coast{position:absolute;inset:0;width:100%;height:100%;z-index:0}\r\n.close-in{position:relative;z-index:2;max-width:720px}\r\n.close h2{font-size:clamp(34px,5.2vw,64px);font-weight:500;letter-spacing:-.04em;color:var(--coast-ink);line-height:1.02}\r\n.close p{margin-top:16px;font-size:17.5px;color:var(--coast-ink);max-width:44ch;margin-left:auto;margin-right:auto}\r\n.close .actions{margin-top:26px}\r\n.close .btn.light{background:var(--coast-light);color:var(--coast-light-ink)}\r\n.close .btn.light:hover{background:var(--coast-light-h)}\r\n.close .btn.dark{background:var(--coast-btn);color:var(--coast-on)}\r\n.close .btn.dark:hover{background:var(--coast-btn-h)}\r\n.close .sub{margin-top:24px;font:400 12.5px/1.4 var(--m);color:var(--coast-ink)}\r\n\r\n/* ---------- footer ---------- */\r\nfooter{border-top:1px solid var(--line);margin-top:150px}\r\n.foot-in{max-width:1240px;margin:0 auto;padding:40px 24px 28px;display:grid;grid-template-columns:1.7fr repeat(3,1fr);gap:32px}\r\n.foot-brand p{margin-top:12px;font-size:14px;color:var(--ink-3);max-width:26ch;line-height:1.5}\r\n.foot-mail{display:inline-block;margin-top:14px;padding:4px 0;font-size:15px;color:var(--ink-2);border-bottom:1px solid var(--line)}\r\n.foot-mail:hover{color:var(--ink);border-color:var(--ink)}\r\n.foot-in h2{font:400 12.5px/1 var(--m);letter-spacing:.14em;text-transform:uppercase;color:var(--ink-2);margin:6px 0 14px}\r\n.foot-in a.fl{display:block;padding:4px 0;font-size:15px;color:var(--ink-2)}\r\n.foot-in a.fl:hover{color:var(--ink)}\r\n.foot-fine{max-width:1240px;margin:0 auto;padding:0 24px 28px;display:flex;flex-wrap:wrap;gap:8px 20px;font:400 12.5px/1.4 var(--m);color:var(--ink-2)}\r\n.foot-fine .sp{margin-left:auto}\r\n@media (max-width:560px){\r\n  .foot-fine{flex-direction:column;align-items:flex-start;gap:4px}\r\n  .foot-fine .sp{margin-left:0}\r\n}\r\n\r\n/* ---------- toast ---------- */\r\n.toast{\r\n  position:fixed;left:50%;bottom:24px;transform:translate(-50%,16px);opacity:0;pointer-events:none;\r\n  background:var(--ink);color:var(--on-ink);padding:12px 18px;border-radius:999px;font-size:14px;font-weight:500;\r\n  transition:.24s cubic-bezier(.16,1,.3,1);z-index:90;max-width:90vw;box-shadow:var(--shadow-card);\r\n}\r\n.toast.on{opacity:1;transform:translate(-50%,0)}\r\n.toast.bad{background:var(--red)}\r\n\r\n/* ==========================================================================\r\n   docs\r\n   ========================================================================== */\r\n.doc{max-width:1108px;margin:0 auto;padding:0 24px}\r\n.doc-h{padding:52px 0 0;max-width:820px}\r\n.doc-h h1{font-size:clamp(34px,5vw,58px);font-weight:500;letter-spacing:-.04em}\r\n.doc-h p{margin-top:16px;font-size:18px;line-height:1.5;color:var(--text)}\r\n.doc-toc{position:sticky;top:69px;z-index:20;display:flex;gap:6px;margin:32px -24px 0;padding:10px 24px;overflow-x:auto;\r\n  background:var(--bg);scrollbar-width:none}\r\n.doc-toc::-webkit-scrollbar{display:none}\r\n.doc-toc a{flex:none;padding:7px 14px;border-radius:999px;font:400 13px/1 var(--m);color:var(--ink-2);background:var(--wash);transition:background .18s ease,color .18s ease}\r\n.doc-toc a:hover{background:var(--wash-3);color:var(--ink)}\r\n.doc-toc a.on{background:var(--ink);color:var(--on-ink)}\r\n.grp{scroll-margin-top:136px}\r\n.note{\r\n  margin-top:26px;display:flex;gap:12px;align-items:flex-start;padding:16px 18px;border-radius:18px;\r\n  background:var(--blue-t);font-size:15px;color:var(--note-ink);line-height:1.5;\r\n}\r\n.note svg{width:17px;height:17px;flex:none;color:var(--blue-d);margin-top:2px}\r\n.note code{font:400 13px/1 var(--m);background:var(--surface);padding:2px 6px;border-radius:5px;color:var(--blue-d)}\r\n.grp{margin:52px 0 0;font-weight:400;display:flex;align-items:center;gap:10px;font:400 12px/1 var(--m);letter-spacing:.16em;text-transform:uppercase;color:var(--ink-3)}\r\n.grp:after{content:\"\";flex:1;height:1px;background:var(--line)}\r\n.ep{margin-top:16px;background:var(--wash);border-radius:24px;padding:8px;min-width:0}\r\n.ep-in{background:var(--surface);border-radius:18px;overflow:hidden;min-width:0}\r\n.ep-h{display:flex;align-items:center;gap:12px;padding:14px 18px;flex-wrap:wrap}\r\n.ep-h .v{\r\n  font:500 10.5px/1 var(--m);letter-spacing:.08em;padding:5px 7px;border-radius:6px;flex:none;\r\n  background:var(--wash);color:var(--ink-2);\r\n}\r\n.ep-h .v.put{background:var(--blue-t);color:var(--blue-d)}\r\n.ep-h .v.post{background:var(--lilac);color:var(--lilac-ink)}\r\n.ep-h .v.get{background:var(--lime);color:var(--lime-ink)}\r\n.ep-h .v.del{background:var(--pink);color:var(--pink-ink)}\r\n.ep-h .p{font:400 14.5px/1.4 var(--m);color:var(--ink);overflow-wrap:anywhere}\r\n.ep-h .tag{margin-left:auto;font:400 10.5px/1 var(--m);letter-spacing:.1em;text-transform:uppercase;color:var(--ink-3);white-space:nowrap}\r\n.ep-b{padding:0 18px 18px}\r\n.ep-b>p{font-size:15.5px;line-height:1.55;color:var(--text);max-width:68ch;margin:0 0 16px}\r\n.ep-b>p:last-child{margin-bottom:0}\r\n.ep-b code{font:400 13px/1 var(--m);color:var(--blue-d);background:var(--blue-t);padding:2px 6px;border-radius:5px}\r\n.ep-b .lbl{margin-top:16px}\r\n.ep-cols{display:grid;grid-template-columns:1fr 1fr;gap:12px;min-width:0}\r\n.ep-cols>*{min-width:0}\r\n.tablewrap-x{overflow-x:auto;margin-top:16px;-webkit-overflow-scrolling:touch}\r\ntable.exp{width:100%;min-width:420px;border-collapse:separate;border-spacing:0;font-size:15px}\r\ntable.exp th{text-align:left;padding:10px 14px;font:400 10.5px/1.4 var(--m);letter-spacing:.12em;text-transform:uppercase;color:var(--ink-3);border-bottom:1px solid var(--line);font-weight:400}\r\ntable.exp td{padding:12px 14px;border-bottom:1px solid var(--line-2);color:var(--text)}\r\ntable.exp tr:last-child td{border-bottom:0}\r\ntable.exp td:first-child{font:400 13.5px/1 var(--m);color:var(--ink);width:110px}\r\ntable.exp td.fx{color:var(--ink)}\r\n.pill{display:inline-block;font:400 11.5px/1 var(--m);padding:4px 8px;border-radius:999px;background:var(--wash);color:var(--ink);white-space:nowrap}\r\n.pill.warn{background:var(--lemon);color:var(--lemon-ink)}\r\n.pill.never{background:var(--blue-t);color:var(--blue-d)}\r\n.pill.dead{background:var(--red-t);color:var(--red)}\r\n\r\n/* ==========================================================================\r\n   dashboard\r\n   ========================================================================== */\r\n.dash{max-width:1208px;margin:0 auto;padding:8px 24px 0}\r\n.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}\r\n.stat{background:var(--wash);border-radius:20px;padding:18px 20px;min-width:0}\r\n.stat .k{font:400 11px/1 var(--m);letter-spacing:.12em;text-transform:uppercase;color:var(--ink-3)}\r\n.stat .v{font:500 26px/1 var(--f);letter-spacing:-.03em;color:var(--ink);margin-top:10px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-height:26px;font-variant-numeric:tabular-nums}\r\n.stat .v.loading{width:56%;max-width:120px;border-radius:7px;background:linear-gradient(90deg,var(--wash-2) 0%,var(--wash-3) 40%,var(--wash-2) 80%) 0 0/300% 100%}\r\n.sk{height:13px;max-width:100%;border-radius:5px;background:linear-gradient(90deg,var(--wash) 0%,var(--wash-2) 40%,var(--wash) 80%) 0 0/300% 100%}\r\n.stat.am .v{color:var(--blue-d)}\r\n.up{margin-top:16px;background:var(--wash);border-radius:24px;padding:20px}\r\n.up .top{display:flex;flex-wrap:wrap;gap:8px 14px;align-items:baseline;justify-content:space-between;margin-bottom:14px}\r\n.up .top .h{font-size:15px;color:var(--ink);font-weight:500}\r\n.up .top .h em{font-style:normal;color:var(--ink-3);font-weight:400;font-size:13.5px;margin-left:6px}\r\n.up .row{display:grid;grid-template-columns:minmax(0,1fr) 180px auto;gap:10px;align-items:center}\r\n.up input[type=file]{\r\n  width:100%;min-width:0;font:400 13px var(--m);color:var(--ink-2);padding:0;background:var(--surface);\r\n  border-radius:14px;height:48px;line-height:48px;\r\n}\r\n.up input[type=file]::file-selector-button{\r\n  appearance:none;border:0;background:var(--ink);color:var(--on-ink);font:500 14px/1 var(--f);\r\n  padding:0 18px;height:48px;border-radius:14px;cursor:pointer;margin-right:14px;\r\n}\r\n.up input[type=file]::file-selector-button:hover{background:var(--ink-hover)}\r\n.up select{height:48px;background:var(--surface)}\r\n#progress{font:400 12.5px/1.5 var(--m);color:var(--ink-2);margin-top:10px;min-height:16px}\r\n.files{margin-top:16px;background:var(--wash);border-radius:24px;padding:8px;min-width:0}\r\n.files-in{background:var(--surface);border-radius:18px;overflow:hidden;min-width:0}\r\n.files-h{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;padding:16px 18px 12px}\r\n.files-h .t{font-size:16px;font-weight:500}\r\n.files-h .t em{font-style:normal;color:var(--ink-3);font-weight:400;margin-left:8px;font-size:14px}\r\n.filters{display:grid;grid-template-columns:minmax(0,1fr) 170px 160px;gap:8px;padding:0 18px 16px}\r\n.filters input,.filters select{height:44px;font-size:14px}\r\n.bulkbar{display:none;gap:12px;align-items:center;justify-content:space-between;padding:10px 18px;background:var(--lemon)}\r\n.bulkbar.on{display:flex}\r\n.bulkbar .n{font-size:13px;font-weight:500;color:var(--lemon-ink)}\r\n.bulkbar>div{display:flex;gap:6px}\r\n.tablewrap{overflow-x:auto;border-top:1px solid var(--line-2)}\r\ntable.files-t{width:100%;min-width:880px;border-collapse:collapse}\r\ntable.files-t th{text-align:left;padding:11px 14px;font:400 10.5px/1.4 var(--m);letter-spacing:.12em;text-transform:uppercase;color:var(--ink-3);border-bottom:1px solid var(--line);white-space:nowrap;font-weight:400}\r\ntable.files-t th.cb{width:40px;padding-left:18px}\r\ntable.files-t td{padding:11px 14px;border-bottom:1px solid var(--line-2);vertical-align:middle;font-size:14px;color:var(--ink-2)}\r\ntable.files-t tr:last-child td{border-bottom:0}\r\ntable.files-t tr:hover td{background:var(--row-hover)}\r\n.fn{display:flex;align-items:center;gap:11px;min-width:0}\r\n.fn .g{width:34px;height:34px;border-radius:10px;background:var(--wash);display:grid;place-items:center;color:var(--blue-d);flex:none}\r\n.fn .g svg{width:16px;height:16px}\r\n.fn .meta{min-width:0}\r\n.fn .n{font-weight:500;color:var(--ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:280px}\r\n.fn .ct{font:400 11.5px/1.4 var(--m);color:var(--ink-2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:2px}\r\n.badge{display:inline-block;margin-left:7px;font:400 9.5px/1 var(--m);letter-spacing:.08em;text-transform:uppercase;color:var(--blue-d);background:var(--blue-t);padding:2px 5px;border-radius:5px;vertical-align:1px}\r\n.rowact{display:flex;gap:4px;flex-wrap:nowrap}\r\n.mini{\r\n  height:30px;padding:0 11px;border:0;border-radius:999px;background:var(--wash);color:var(--ink);\r\n  font:500 12px/1 var(--f);cursor:pointer;white-space:nowrap;transition:background .14s ease,color .14s ease;\r\n}\r\n.mini.dng{color:var(--red)}\r\n.mini:hover{background:var(--wash-3);color:var(--ink)}\r\n.mini.dng:hover{background:var(--red-t);color:var(--red)}\r\n.empty{padding:54px 20px;text-align:center}\r\n.empty svg{width:28px;height:28px;color:var(--ink-3);margin-bottom:12px}\r\n.empty b{display:block;font-size:16px;font-weight:500;color:var(--ink)}\r\n.empty p{color:var(--ink-3);font-size:14px;margin-top:5px}\r\ninput[type=checkbox]{width:16px;height:16px;accent-color:var(--blue);cursor:pointer;vertical-align:middle;border-radius:4px}\r\n\r\n.modal{position:fixed;inset:0;z-index:95;display:none;align-items:center;justify-content:center;padding:20px;background:rgba(19,19,22,.34);backdrop-filter:blur(4px)}\r\n.modal.on{display:flex}\r\n.modal .card{width:100%;max-width:660px;max-height:86vh;overflow:auto;background:var(--surface);border-radius:28px;padding:22px;box-shadow:var(--shadow-card);animation:rise .3s cubic-bezier(.16,1,.3,1) both}\r\n.modal .mh{display:flex;align-items:center;justify-content:space-between;gap:14px;margin-bottom:16px}\r\n.modal .mh span{font-size:16px;font-weight:500}\r\n.kv{display:grid;grid-template-columns:1fr 1fr;gap:8px}\r\n.kv div{background:var(--wash);border-radius:14px;padding:12px 14px;min-width:0}\r\n.kv .k{font:400 10px/1 var(--m);letter-spacing:.12em;text-transform:uppercase;color:var(--ink-3)}\r\n.kv .v{font-size:13.5px;color:var(--ink);margin-top:5px;word-break:break-all}\r\n.kv .wide{grid-column:1/-1}\r\n\r\n/* ==========================================================================\r\n   status + preview\r\n   ========================================================================== */\r\n.status{min-height:calc(100vh - 260px);display:grid;place-items:center;padding:60px 24px 80px;text-align:center}\r\n.status .box{max-width:560px;width:100%}\r\n.status .code{font:400 12px/1 var(--m);letter-spacing:.2em;text-transform:uppercase;color:var(--blue-d);margin-bottom:16px}\r\n.status h1{font-size:clamp(32px,5vw,48px);font-weight:500;letter-spacing:-.04em}\r\n.status p{margin-top:16px;font-size:17px;color:var(--text);max-width:44ch;margin-left:auto;margin-right:auto}\r\n.status .a{margin-top:28px;display:flex;justify-content:center;gap:10px;flex-wrap:wrap}\r\n.status shell-sprite{--sprite-size:92px;display:block;margin:0 auto 22px}\r\n\r\n.pv{max-width:980px;margin:0 auto;padding:16px 24px 0}\r\n.pv-card{background:var(--wash);border-radius:28px;padding:8px}\r\n.pv-in{background:var(--surface);border-radius:22px;overflow:hidden}\r\n.pv-h{display:flex;flex-wrap:wrap;align-items:center;gap:14px;padding:16px 18px}\r\n.pv-h .g{width:40px;height:40px;border-radius:12px;background:var(--wash);display:grid;place-items:center;color:var(--blue-d);flex:none}\r\n.pv-h .g svg{width:19px;height:19px}\r\n.pv-h .meta{min-width:0;flex:1}\r\n.pv-h .n{font-size:16px;font-weight:500;color:var(--ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\r\n.pv-h .s{font:400 12px/1.4 var(--m);color:var(--ink-3);margin-top:3px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\r\n.pv-h .s b{color:var(--blue-d);font-weight:400}\r\n.pv-h .acts{gap:6px}\r\n.pv-b{padding:18px;display:grid;place-items:center;min-height:240px;background:var(--wash);border-radius:18px;margin:0 8px 8px}\r\n.pv-b img,.pv-b video{max-width:100%;max-height:70vh;display:block;border-radius:12px}\r\n.pv-b audio{width:100%;max-width:520px}\r\n.pv-b iframe{width:100%;height:72vh;border:0;border-radius:12px;background:var(--surface)}\r\n.pv-b pre{max-height:68vh;width:100%;overflow:auto;white-space:pre-wrap;word-break:break-word;background:var(--surface)}\r\n.pv-f{display:flex;gap:8px;padding:8px 8px 4px}\r\n.pv-f input{flex:1;background:var(--wash)}\r\n.nopv{display:grid;place-items:center;gap:10px;text-align:center;color:var(--ink-3);font-size:14.5px;padding:30px 0}\r\n.nopv svg{width:26px;height:26px}\r\n.pv-foot{max-width:980px;margin:18px auto 0;padding:0 24px;font-size:14px;color:var(--ink-3)}\r\n.pv-foot a{color:var(--blue-d);border-bottom:1px solid var(--blue-t)}\r\n\r\n/* ==========================================================================\r\n   responsive\r\n   ========================================================================== */\r\n@media (max-width:1080px){\r\n  .sec-head{grid-template-columns:1fr;gap:22px}\r\n  .sec-head p{max-width:56ch}\r\n  .faq{grid-template-columns:1fr;gap:32px}\r\n  .faq-side shell-sprite{--sprite-size:88px;margin-top:26px}\r\n  .foot-in{grid-template-columns:1.4fr repeat(3,1fr)}\r\n  .steps{grid-template-columns:1fr 1fr}\r\n  .req,.ep-cols{grid-template-columns:minmax(0,1fr)}\r\n}\r\n@media (max-width:980px){\r\n  .life-grid{grid-template-columns:1fr}\r\n  .signin{grid-template-columns:1fr}\r\n  .moments{grid-template-columns:1fr}\r\n  .stats{grid-template-columns:1fr 1fr}\r\n  .stage{padding:44px 20px 56px;border-radius:24px}\r\n}\r\n@media (max-width:860px){\r\n  header.bar{padding:14px 16px}\r\n  .bar>nav a:not(.cta){display:none}\r\n  .bar>nav .dashbar-actions{display:none}\r\n  details.menu{display:block}\r\n  .bar nav{margin-left:auto}\r\n  .hero{padding:52px 16px 0}\r\n  .hero h1{font-size:clamp(42px,8.6vw,64px);letter-spacing:-.045em}\r\n  .stage-wrap{padding:0 12px;margin-top:40px}\r\n  .stage{padding:36px 12px 44px;border-radius:22px}\r\n  .win-body{padding:12px}\r\n  .win-note{display:none}\r\n  .dropzone{grid-template-columns:auto minmax(0,1fr);gap:14px;padding:22px 18px;border-radius:16px}\r\n  .dz-icon{width:44px;height:44px;border-radius:14px}\r\n  .dz-icon svg{width:20px;height:20px}\r\n  .dz-say b{font-size:17px}\r\n  .dz-say em{font-size:13px}\r\n  .dz-go{grid-column:1/-1;justify-self:start}\r\n  .facts span{font-size:12px;padding:5px 10px}\r\n  .sec{margin-top:84px;padding:0 16px}\r\n  .rail{margin-top:32px;padding:0 16px;gap:12px 22px}\r\n  .rail>p{font-size:14px}\r\n  .rail ul{gap:10px 18px}\r\n  .rail li{font-size:13px}\r\n  .statement,.mask-sec{margin-top:84px;padding:0 16px}\r\n  .close{margin-top:84px;border-radius:24px;padding:56px 18px 80px;min-height:420px}\r\n  footer{margin-top:84px}\r\n  .foot-in{grid-template-columns:1fr 1fr;gap:24px;padding:32px 16px 20px}\r\n  .foot-brand{grid-column:1/-1}\r\n  .foot-fine{padding:0 16px 24px}\r\n  .doc,.dash,.pv{padding-left:16px;padding-right:16px}\r\n  .doc-toc{margin-left:-16px;margin-right:-16px;padding:10px 16px;top:72px}\r\n  .qv,.qs .a{padding-right:26px}\r\n  .qs summary{padding:16px 14px 16px 22px;font-size:17px}\r\n  .qs .a{padding:0 22px 22px}\r\n  .card{padding:22px;border-radius:24px}\r\n  .moment{padding:24px 18px 18px}\r\n  .fig{min-height:0;margin-top:16px}\r\n  .life{grid-template-columns:56px minmax(0,1fr);gap:10px;padding:10px 12px}\r\n  .locked .big b{font-size:54px}\r\n  .steps{gap:12px}\r\n  .step{padding:18px 18px 26px}\r\n  .mask-word{margin-top:18px}\r\n}\r\n@media (max-width:640px){\r\n  .hero h1{font-size:clamp(38px,10.4vw,52px)}\r\n  h1 shell-sprite{--sprite-size:max(.78em,40px)}\r\n  .lede{font-size:16.5px}\r\n  .actions{width:100%}\r\n  .actions .btn{flex:1 1 auto;justify-content:center}\r\n  .avail{font-size:12.5px;padding:8px 12px;white-space:nowrap;max-width:100%}\r\n  .avail>b,.avail>i{display:none}\r\n  .peek{gap:6px;right:2%}\r\n  .peek shell-sprite{--sprite-size:30px}\r\n  .stage{padding:30px 8px 40px}\r\n  .win{border-radius:14px}\r\n  .win-bar{height:34px;padding:0 10px;gap:8px}\r\n  .lights i{width:10px;height:10px}\r\n  .lights{gap:6px}\r\n  .win-title{font-size:11.5px}\r\n  .dropzone{grid-template-columns:1fr;text-align:left;gap:12px}\r\n  .dz-icon{display:none}\r\n  .q,.slip{grid-template-columns:minmax(0,1fr)}\r\n  .q .sub{flex-wrap:wrap}\r\n  .slip .acts{justify-content:flex-start}\r\n  pre{font-size:11.5px;line-height:1.7;padding:14px}\r\n  .tabs{padding:6px}\r\n  .tab{font-size:12px;padding:8px 11px}\r\n  .pane{padding:14px}\r\n  .steps{grid-template-columns:1fr}\r\n  .stats{grid-template-columns:1fr 1fr;gap:8px}\r\n  .stat{padding:14px}\r\n  .stat .v{font-size:21px}\r\n  .up{padding:14px}\r\n  .up .row{grid-template-columns:1fr}\r\n  .filters{grid-template-columns:1fr;padding:0 12px 12px}\r\n  .files-h{padding:14px 12px 10px}\r\n  .stat .k{font-size:10px}\r\n  .kv{grid-template-columns:1fr}\r\n  .doc-h{padding-top:32px}\r\n  .doc-h p{font-size:16px}\r\n  .ep{margin-top:12px;padding:6px}\r\n  .ep-b{padding:0 14px 14px}\r\n  .ep-h{padding:12px 14px;gap:9px}\r\n  .ep-h .tag{margin-left:0;width:100%}\r\n  .mask-facts{flex-direction:column;align-items:flex-start;display:inline-flex;text-align:left;gap:8px}\r\n  .signin .copy,.form-card{padding:22px;border-radius:24px}\r\n  .close h2{font-size:32px}\r\n  .toast{font-size:13px;padding:10px 15px}\r\n}\r\n@media (max-width:560px){\r\n  /* dashboard header: keep brand + menu only, move actions into the sheet */\r\n  .dashbar-actions{display:none}\r\n}\r\n@media (max-width:400px){\r\n  header.bar{gap:8px;padding:12px 14px}\r\n  .brand{font-size:14.5px;gap:7px;min-width:0;overflow:hidden;text-overflow:ellipsis}\r\n  .brand .mk{width:24px;height:24px}\r\n  .bar>nav{gap:0;min-width:0}\r\n  .bar>nav a.cta{padding:7px 11px;font-size:13px;margin-left:0}\r\n  details.menu{margin-left:2px}\r\n  details.menu>summary{width:38px;height:38px}\r\n  .hero{padding:40px 14px 0}\r\n  .facts{display:grid;grid-template-columns:1fr 1fr;gap:6px}\r\n  .facts span{justify-content:center;min-width:0;overflow:hidden;text-overflow:ellipsis}\r\n  .qs summary{font-size:16px;padding:14px 12px 14px 18px;gap:10px}\r\n  .qs .a{padding:0 18px 18px}\r\n  .qs .plus{width:30px;height:30px}\r\n  .readout{font-size:12.5px}\r\n  .life{grid-template-columns:40px minmax(0,1fr) 64px;column-gap:8px;padding:6px 10px}\r\n  .life .d{font-size:10.5px}\r\n  .locked .big b{font-size:44px}\r\n  .mask-facts{font-size:13.5px}\r\n  .close h2{font-size:28px}\r\n  .close{padding:48px 16px 72px}\r\n  .status shell-sprite{--sprite-size:76px}\r\n  .pv-h .acts{width:100%}\r\n  .pv-f{flex-wrap:wrap}\r\n  .pv-f .btn{flex:1}\r\n  .steps{grid-template-columns:1fr}\r\n  .stat .v{font-size:19px}\r\n}\r\n\r\n/* ==========================================================================\r\n   motion\r\n   One authored moment (the hero assembling in its sky), then motion that\r\n   explains: pixels building, mechanisms acting out, state confirming.\r\n   Every hidden start state is scoped to html.motion (set before paint) or\r\n   html.io (set by the observer script), so content is visible without JS.\r\n   ========================================================================== */\r\n\r\n/* ---- always-on feedback (kept under reduced motion as colour/opacity) ---- */\r\n.cloud-layer{position:absolute;left:0;top:0;width:100%;height:150px;z-index:1;pointer-events:none}\r\n.clouds{animation:drift 140s linear infinite;animation-play-state:paused}\r\n.clouds.far{animation-duration:220s}\r\n[data-loop].live .clouds{animation-play-state:running}\r\n@keyframes drift{to{transform:translateX(1200px)}}\r\n\r\n.dropzone .dz-icon svg{transition:transform .4s var(--ease)}\r\n.dropzone:hover .dz-icon svg{transform:translateY(-2px)}\r\n.dropzone.over .dz-icon{background:var(--blue);color:#fff}\r\n.dropzone.over .dz-icon svg{animation:lift .9s var(--ease) infinite}\r\n@keyframes lift{0%,100%{transform:translateY(1px)}50%{transform:translateY(-4px)}}\r\n.dz-icon{transition:background .2s ease,color .2s ease}\r\n\r\n.slip.fresh{animation:rise .34s var(--ease) both,fresh 1.6s ease-out .1s both}\r\n@keyframes fresh{from{background:var(--blue-t)}to{background:transparent}}\r\n\r\n.pane .req>div{animation:paneIn .32s var(--ease) both}\r\n.pane .req>div+div{animation-delay:.05s}\r\n@keyframes paneIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}\r\n\r\n.qs details::details-content{block-size:0;overflow:clip;opacity:0;\r\n  transition:block-size .38s var(--ease),opacity .26s ease,content-visibility .38s allow-discrete}\r\n.qs details[open]::details-content{block-size:auto;opacity:1}\r\n.qs .plus{transition:transform .32s var(--ease),background .2s ease}\r\n.qs summary:hover .plus{background:var(--ink)}\r\n.qs summary:hover .plus:before,.qs summary:hover .plus:after{background:var(--surface)}\r\n.qs .plus:before,.qs .plus:after{transition:background .2s ease}\r\n\r\n.life .bar i{transform-origin:left center;transition:background .2s ease,height .2s var(--ease)}\r\n#ro-date.flip{animation:flip .38s var(--ease)}\r\n@keyframes flip{from{opacity:0;transform:translateY(5px);filter:blur(3px)}to{opacity:1;transform:none;filter:none}}\r\n\r\n.stat .v.loading,.sk{animation:shimmer 1.4s linear infinite}\r\n@keyframes shimmer{from{background-position:100% 0}to{background-position:-50% 0}}\r\n.stat .v.land{animation:flip .4s var(--ease)}\r\n.modal.on{animation:fadeIn .2s ease both}\r\n@keyframes fadeIn{from{opacity:0}to{opacity:1}}\r\n.modal .card{animation:pop .34s var(--ease) both}\r\n@keyframes pop{from{opacity:0;transform:translateY(10px) scale(.98)}to{opacity:1;transform:none}}\r\n\r\n.btn.dark,.btn.blue{box-shadow:0 1px 0 rgba(255,255,255,.08) inset,0 6px 16px -8px rgba(19,19,22,.5)}\r\n.btn.dark:hover,.btn.blue:hover{box-shadow:0 1px 0 rgba(255,255,255,.08) inset,0 10px 22px -10px rgba(19,19,22,.55)}\r\n.close .btn.dark{box-shadow:0 8px 20px -10px rgba(11,36,56,.7)}\r\n\r\n/* ---- the hero: lines lift out of soft focus, the bot drops in, the window\r\n        rises off the grass, and the crew pops up behind it ---- */\r\n.motion .hero .avail{animation:enter .6s var(--ease) .05s both}\r\n.motion .hero h1 .ln{display:inline-block;animation:lineIn .9s var(--ease) both}\r\n.motion .hero h1 .ln:first-child{animation-delay:.12s}\r\n.motion .hero h1 .ln:last-child{animation-delay:.3s}\r\n.motion .hero h1 shell-sprite{animation:drop .8s cubic-bezier(.3,1.35,.5,1) .5s both}\r\n.motion .hero .lede{animation:enter .7s var(--ease) .46s both}\r\n.motion .hero .actions{animation:enter .7s var(--ease) .56s both}\r\n.motion .hero .hint{animation:enter .7s var(--ease) .64s both}\r\n.motion .stage{animation:stageIn 1s var(--ease) .5s both}\r\n.motion .stage .win{animation:winUp 1s var(--ease) .72s both}\r\n.motion .peek shell-sprite{animation:peek .5s cubic-bezier(.3,1.5,.55,1) both}\r\n.motion .peek shell-sprite:nth-child(1){animation-delay:1.45s}\r\n.motion .peek shell-sprite:nth-child(2){animation-delay:1.58s}\r\n.motion .peek shell-sprite:nth-child(3){animation-delay:1.71s}\r\n.motion .rail li{animation:enter .5s var(--ease) both}\r\n.motion .rail li:nth-child(1){animation-delay:1.1s}\r\n.motion .rail li:nth-child(2){animation-delay:1.16s}\r\n.motion .rail li:nth-child(3){animation-delay:1.22s}\r\n.motion .rail li:nth-child(4){animation-delay:1.28s}\r\n.motion .rail li:nth-child(5){animation-delay:1.34s}\r\n.motion .rail>p{animation:enter .5s var(--ease) 1.04s both}\r\n@keyframes enter{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:none}}\r\n@keyframes lineIn{from{opacity:0;transform:translateY(.32em);filter:blur(10px)}to{opacity:1;transform:none;filter:blur(0)}}\r\n@keyframes drop{0%{opacity:0;transform:translateY(-70%) scale(.9,1.1)}55%{opacity:1;transform:translateY(4%) scale(1.12,.86)}100%{opacity:1;transform:none}}\r\n@keyframes stageIn{from{opacity:0;transform:translateY(28px) scale(.985);clip-path:inset(8% 3% 0 3% round 28px)}to{opacity:1;transform:none;clip-path:inset(0 0 0 0 round 28px)}}\r\n@keyframes winUp{from{opacity:0;transform:translateY(60px)}to{opacity:1;transform:none}}\r\n@keyframes peek{0%{opacity:0;transform:translateY(105%)}1%{opacity:1}100%{opacity:1;transform:none}}\r\n\r\n/* status pages: the character lands, then the message */\r\n.motion .status shell-sprite{animation:drop .8s cubic-bezier(.3,1.35,.5,1) .1s both}\r\n.motion .status .code,.motion .status h1,.motion .status p,.motion .status .a{animation:enter .6s var(--ease) both}\r\n.motion .status .code{animation-delay:.3s}\r\n.motion .status h1{animation-delay:.36s}\r\n.motion .status p{animation-delay:.44s}\r\n.motion .status .a{animation-delay:.52s}\r\n.motion .pv-card{animation:enter .6s var(--ease) .05s both}\r\n.motion .doc-h{animation:enter .6s var(--ease) both}\r\n\r\n/* ---- scroll reveals (html.io only) ---- */\r\n.io .sec-head[data-reveal]>*{opacity:0;transform:translateY(22px);filter:blur(6px);\r\n  transition:opacity .8s var(--ease),transform .9s var(--ease),filter .8s var(--ease)}\r\n.io .sec-head[data-reveal]>*+*{transition-delay:.1s}\r\n.io .sec-head[data-reveal].in>*{opacity:1;transform:none;filter:none}\r\n\r\n.io .statement[data-reveal] p{opacity:0;transform:translateY(24px);transition:opacity .9s var(--ease),transform 1s var(--ease)}\r\n.io .statement[data-reveal].in p{opacity:1;transform:none}\r\n.io .statement[data-reveal] .stk{transition:transform .9s cubic-bezier(.3,1.4,.5,1) .35s}\r\n.io .statement[data-reveal]:not(.in) .stk{transform:translateY(30%) rotate(0) scale(.6)}\r\n\r\n/* the 7d builds from the top row down, one pixel row at a time */\r\n.io .mask-word[data-reveal] mask rect[style]{opacity:0}\r\n.io .mask-word[data-reveal].in mask rect[style]{animation:px .01s steps(1,end) both;animation-delay:calc(var(--r) * 70ms + 120ms)}\r\n@keyframes px{to{opacity:1}}\r\n.io .mask-sec .mask-facts span{opacity:0;transform:translateY(8px);transition:opacity .6s var(--ease),transform .6s var(--ease)}\r\n.io .mask-sec:has(.mask-word.in) .mask-facts span{opacity:1;transform:none}\r\n.io .mask-sec .mask-facts span:nth-child(1){transition-delay:.8s}\r\n.io .mask-sec .mask-facts span:nth-child(2){transition-delay:.9s}\r\n.io .mask-sec .mask-facts span:nth-child(3){transition-delay:1s}\r\n\r\n/* panels arrive as a group; lists inside them stagger as lists */\r\n.io .life-grid[data-reveal]>*,.io .moments[data-reveal]>*,.io .steps[data-reveal]>*,.io .signin[data-reveal]>*,.io .api-shell[data-reveal],.io .qs[data-reveal]>*{\r\n  opacity:0;transform:translateY(26px);transition:opacity .7s var(--ease),transform .8s var(--ease)}\r\n.io .api-shell[data-reveal].in,.io [data-reveal].in>*{opacity:1;transform:none}\r\n.io [data-reveal]>*:nth-child(2){transition-delay:.08s}\r\n.io [data-reveal]>*:nth-child(3){transition-delay:.16s}\r\n.io [data-reveal]>*:nth-child(4){transition-delay:.24s}\r\n.io .qs[data-reveal]>*:nth-child(5){transition-delay:.3s}\r\n.io .qs[data-reveal]>*:nth-child(6){transition-delay:.36s}\r\n\r\n.io .life-grid[data-reveal]:not(.in) .life .bar i{transform:scaleX(0)}\r\n.io .life-grid[data-reveal].in .life .bar i{animation:grow .8s var(--ease) both;animation-delay:calc(var(--i, 0) * 50ms + .3s)}\r\n@keyframes grow{from{transform:scaleX(0)}to{transform:scaleX(1)}}\r\n\r\n/* each behaviour card acts out the mechanism it describes */\r\n.io .moments[data-reveal]:not(.in) .track i,.io .moments[data-reveal]:not(.in) .track u{transform:scaleX(0)}\r\n.moments .track i,.moments .track u{transform-origin:left center}\r\n.io .moments[data-reveal].in .track i{animation:grow 1.2s var(--ease) .5s both}\r\n.io .moments[data-reveal].in .track u{animation:grow .7s var(--ease) 1.5s both}\r\n.io .moments[data-reveal].in .paste kbd{animation:press .5s ease 1s 2 both}\r\n@keyframes press{0%,100%{transform:none;box-shadow:0 1px 0 var(--line)}45%{transform:translateY(1px);box-shadow:0 0 0 var(--line);background:var(--blue-t);color:var(--blue-d)}}\r\n.io .moments[data-reveal]:not(.in) .bytes span.on{background:var(--wash);color:var(--ink-2)}\r\n.moments .bytes span{transition:background .4s ease 1.1s,color .4s ease 1.1s}\r\n.io .moments[data-reveal]:not(.in) .brow.on i{background:transparent;box-shadow:inset 0 0 0 1.5px var(--line)}\r\n.io .moments[data-reveal]:not(.in) .brow.on i:after{transform:rotate(42deg) scale(0)}\r\n.moments .brow i{transition:background .25s ease,box-shadow .25s ease}\r\n.moments .brow i:after{transition:transform .35s cubic-bezier(.3,1.6,.5,1)}\r\n.moments .brow:nth-child(1) i,.moments .brow:nth-child(1) i:after{transition-delay:.9s}\r\n.moments .brow:nth-child(2) i,.moments .brow:nth-child(2) i:after{transition-delay:1.2s}\r\n.io .moments[data-reveal]:not(.in) .bulkbar{opacity:0;transform:translateY(6px)}\r\n.moments .bulkbar{transition:opacity .5s var(--ease) 1.5s,transform .5s var(--ease) 1.5s}\r\n\r\n/* setup steps: the colour band fills as each step lands */\r\n.io .steps[data-reveal]:not(.in) .step{box-shadow:0 0 0 0 var(--tone) inset}\r\n.io .steps[data-reveal] .step{transition:opacity .7s var(--ease),transform .8s var(--ease),box-shadow .6s var(--ease)}\r\n.io .steps[data-reveal].in .step:nth-child(1){transition-delay:0s,0s,.4s}\r\n.io .steps[data-reveal].in .step:nth-child(2){transition-delay:.08s,.08s,.55s}\r\n.io .steps[data-reveal].in .step:nth-child(3){transition-delay:.16s,.16s,.7s}\r\n.io .steps[data-reveal].in .step:nth-child(4){transition-delay:.24s,.24s,.85s}\r\n\r\n/* closing scene: copy rises over the water */\r\n.io .close[data-reveal] .close-in>*{opacity:0;transform:translateY(20px);transition:opacity .8s var(--ease),transform .9s var(--ease)}\r\n.io .close[data-reveal].in .close-in>*{opacity:1;transform:none}\r\n.io .close[data-reveal].in .close-in>*:nth-child(2){transition-delay:.1s}\r\n.io .close[data-reveal].in .close-in>*:nth-child(3){transition-delay:.2s}\r\n.io .close[data-reveal].in .close-in>*:nth-child(4){transition-delay:.3s}\r\n\r\n/* dashboard rows arrive as a list */\r\n.motion tr.rin td{animation:rowIn .45s var(--ease) both;animation-delay:calc(var(--i) * 28ms)}\r\n@keyframes rowIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}\r\n\r\n\r\n/* ---- scene parts shared by both palettes ---- */\r\n.stars{display:none}\r\n.stars rect{fill:#ffffff;animation:twinkle 3.2s steps(2,end) infinite;animation-delay:var(--d,0s);animation-play-state:paused}\r\n@keyframes twinkle{0%,100%{opacity:.25}50%{opacity:1}}\r\n.coast .k-halo{opacity:.7}\r\n.coast .k-moon-cut{display:none}\r\n.crest.r1{fill:#8fd6f8}.crest.r2{fill:#74ccf6}.crest.r3{fill:#5fc4f1}.crest.r4{fill:#59c3f0}.crest.r5{fill:#4fb8e8}.crest.r6{fill:#3fa9de}\r\n.crest{animation:drift 90s linear infinite;animation-play-state:paused}\r\n.crest.r2{animation-duration:72s}.crest.r3{animation-duration:54s}.crest.r4{animation-duration:40s}.crest.r5{animation-duration:30s}.crest.r6{animation-duration:22s}\r\n.k-mast{fill:#6b4a2b}.k-sail{fill:#fdf4e0}.k-sail2{fill:#e6d8b8}.k-hull{fill:#c0563c}.k-hull2{fill:#93402e}.k-wake{fill:#8fd6f8}\r\n.boat{animation:bob 3s steps(3,end) infinite alternate;animation-play-state:paused}\r\n.boat.far{animation-duration:3.8s;animation-delay:-1.2s}\r\n@keyframes bob{from{transform:translateY(-3px)}to{transform:translateY(3px)}}\r\n.birds{animation:fly 48s linear infinite;animation-play-state:paused}\r\n@keyframes fly{from{transform:translate(-160px,10px)}to{transform:translate(1360px,-30px)}}\r\n.bird{transform-box:fill-box;transform-origin:center;animation:flap .6s steps(2,end) infinite;animation-play-state:paused}\r\n@keyframes flap{to{transform:scaleY(-.5)}}\r\n.glints rect{fill:#ffffff;animation:twinkle 2.6s steps(2,end) infinite;animation-delay:var(--d,0s);animation-play-state:paused}\r\n[data-loop].live .stars rect,[data-loop].live .crest,[data-loop].live .boat,[data-loop].live .birds,[data-loop].live .bird,[data-loop].live .glints rect{animation-play-state:running}\r\n\r\n/* ---- theme toggle ---- */\r\n.theme-t{width:38px;height:38px;margin-left:6px;display:grid;place-items:center;border:0;border-radius:50%;\r\n  background:transparent;color:var(--ink-2);cursor:pointer;flex:none;transition:background .18s ease,color .18s ease}\r\n.theme-t:hover{background:var(--wash);color:var(--ink)}\r\n.theme-t svg{width:18px;height:18px;transition:transform .5s var(--ease)}\r\n.theme-t:active svg{transform:rotate(-30deg) scale(.9)}\r\n.theme-t .i-sun{display:none}\r\n::view-transition-old(root),::view-transition-new(root){animation-duration:.35s;animation-timing-function:ease}\r\nbody,header.bar{transition:background-color .3s ease,color .3s ease}\r\n\r\n/* ==========================================================================\r\n   dark theme: follows the system, or an explicit choice saved by the toggle.\r\n   The pixel scenes switch to their night palette: moon, stars, lamplit sails.\r\n   ========================================================================== */\r\n@media (prefers-color-scheme:dark){\r\n:root:not([data-theme=\"light\"]){\r\n  --bg:#0d0e11;--ink:#ededf0;--ink-2:#c4c4cc;--ink-3:#9a9aa5;--text:#a9a9b4;\r\n  --wash:#16171b;--wash-2:#1d1e23;--wash-3:#27282e;--line:#25262c;--line-2:#1b1c20;\r\n  --blue:#4a8dff;--blue-d:#8ab4ff;--blue-t:#14233f;--lemon:#2c2711;--pink:#331824;--lime:#1e2b10;--lilac:#7a66e0;\r\n  --green-t:#12301f;--red:#ff6b5e;--red-t:#3a1714;\r\n  --surface:#121317;--on-ink:#0d0e11;--ink-hover:#ffffff;--win:#111216;--win-bar:#18191e;--wash-hover:#1b1c21;--row-hover:#16171b;--life-bar:#3b3366;\r\n  --lime-ink:#b5e37a;--pink-ink:#ff9ec6;--lilac-ink:#ffffff;--lemon-ink:#f3dc7a;--num-ink:#f0c46c;--kw-ink:#b99bff;--note-ink:#bcd5ff;--red-t-2:#4a1d19;\r\n  --placeholder:#7c7c86;--sb:#2c2d33;--sb-h:#3c3d44;--sel:#3d3577;--sel-ink:#ffffff;\r\n  --tone-1:#1b5670;--tone-2:#6b5c14;--tone-3:#463f8f;--tone-4:#4d6b12;\r\n  --sky:#142a52;--coast-ink:#eaf2ff;--coast-btn:#eaf2ff;--coast-btn-h:#ffffff;--coast-on:#0b1a33;\r\n  --coast-light:rgba(255,255,255,.1);--coast-light-h:rgba(255,255,255,.18);--coast-light-ink:#eaf2ff;\r\n  --shadow-win:0 40px 90px -30px rgba(0,0,0,.85);--shadow-card:0 18px 40px -16px rgba(0,0,0,.7);\r\n  --shadow-bar:0 1px 0 var(--line),0 10px 30px -18px rgba(0,0,0,.6);--amber-30:#2a4a80;\r\n  color-scheme:dark;\r\n}\r\n:root:not([data-theme=\"light\"]) .sky .k-s0{fill:#132a55}\r\n:root:not([data-theme=\"light\"]) .sky .k-s1{fill:#1a3768}\r\n:root:not([data-theme=\"light\"]) .sky .k-s2{fill:#22467e}\r\n:root:not([data-theme=\"light\"]) .sky .k-s3{fill:#0e2147}\r\n:root:not([data-theme=\"light\"]) .sky .k-g0{fill:#2d5a2b}\r\n:root:not([data-theme=\"light\"]) .sky .k-g1{fill:#3c7036}\r\n:root:not([data-theme=\"light\"]) .sky .k-g2{fill:#1f4320}\r\n:root:not([data-theme=\"light\"]) .sky .k-g3{fill:#27502a}\r\n:root:not([data-theme=\"light\"]) .sky .k-g4{fill:#183519}\r\n:root:not([data-theme=\"light\"]) .k-cf{fill:#24406f}\r\n:root:not([data-theme=\"light\"]) .k-cn{fill:#3d5d93}\r\n:root:not([data-theme=\"light\"]) .stars{display:inline}\r\n:root:not([data-theme=\"light\"]) .coast .k-c0{fill:#173462}\r\n:root:not([data-theme=\"light\"]) .coast .k-c1{fill:#122a52}\r\n:root:not([data-theme=\"light\"]) .coast .k-c2{fill:#0d1f40}\r\n:root:not([data-theme=\"light\"]) .coast .k-halo{fill:#1a3768;opacity:1}\r\n:root:not([data-theme=\"light\"]) .coast .k-sun{fill:#f4efd8}\r\n:root:not([data-theme=\"light\"]) .coast .k-moon-cut{display:inline;fill:#1a3768}\r\n:root:not([data-theme=\"light\"]) .coast .k-bird{display:none}\r\n:root:not([data-theme=\"light\"]) .coast .k-w0{fill:#12305e}\r\n:root:not([data-theme=\"light\"]) .coast .k-hz{fill:#2a5a99}\r\n:root:not([data-theme=\"light\"]) .coast .k-w1{fill:#0e2650}\r\n:root:not([data-theme=\"light\"]) .coast .k-w2{fill:#0a1c3e}\r\n:root:not([data-theme=\"light\"]) .crest.r1{fill:#2b528d}\r\n:root:not([data-theme=\"light\"]) .crest.r2{fill:#29508b}\r\n:root:not([data-theme=\"light\"]) .crest.r3{fill:#26497f}\r\n:root:not([data-theme=\"light\"]) .crest.r4{fill:#234677}\r\n:root:not([data-theme=\"light\"]) .crest.r5{fill:#1f4170}\r\n:root:not([data-theme=\"light\"]) .crest.r6{fill:#1b3a66}\r\n:root:not([data-theme=\"light\"]) .glints rect{fill:#f4efd8}\r\n:root:not([data-theme=\"light\"]) .k-mast{fill:#4a3420}\r\n:root:not([data-theme=\"light\"]) .k-sail{fill:#c9c3b0}\r\n:root:not([data-theme=\"light\"]) .k-sail2{fill:#a49e8c}\r\n:root:not([data-theme=\"light\"]) .k-hull{fill:#7a3a2c}\r\n:root:not([data-theme=\"light\"]) .k-hull2{fill:#5e2d22}\r\n:root:not([data-theme=\"light\"]) .k-wake{fill:#2a5a99}\r\n:root:not([data-theme=\"light\"]) .statement .stk .scr{fill:#14233f}\r\n:root:not([data-theme=\"light\"]) .statement .stk.cld g:first-child{fill:#3d5d93}\r\n:root:not([data-theme=\"light\"]) .statement .stk.cld g:last-child{fill:#2b4a7d}\r\n:root:not([data-theme=\"light\"]) .theme-t .i-sun{display:block}\r\n:root:not([data-theme=\"light\"]) .theme-t .i-moon{display:none}\r\n:root:not([data-theme=\"light\"]) .lights i{filter:saturate(.8) brightness(.9)}\r\n:root:not([data-theme=\"light\"]) .peek shell-sprite svg{filter:drop-shadow(0 1px 0 rgba(0,0,0,.3))}\r\n:root:not([data-theme=\"light\"]) img,:root:not([data-theme=\"light\"]) video{filter:brightness(.95)}\r\n}\r\n:root[data-theme=\"dark\"]{\r\n  --bg:#0d0e11;--ink:#ededf0;--ink-2:#c4c4cc;--ink-3:#9a9aa5;--text:#a9a9b4;\r\n  --wash:#16171b;--wash-2:#1d1e23;--wash-3:#27282e;--line:#25262c;--line-2:#1b1c20;\r\n  --blue:#4a8dff;--blue-d:#8ab4ff;--blue-t:#14233f;--lemon:#2c2711;--pink:#331824;--lime:#1e2b10;--lilac:#7a66e0;\r\n  --green-t:#12301f;--red:#ff6b5e;--red-t:#3a1714;\r\n  --surface:#121317;--on-ink:#0d0e11;--ink-hover:#ffffff;--win:#111216;--win-bar:#18191e;--wash-hover:#1b1c21;--row-hover:#16171b;--life-bar:#3b3366;\r\n  --lime-ink:#b5e37a;--pink-ink:#ff9ec6;--lilac-ink:#ffffff;--lemon-ink:#f3dc7a;--num-ink:#f0c46c;--kw-ink:#b99bff;--note-ink:#bcd5ff;--red-t-2:#4a1d19;\r\n  --placeholder:#7c7c86;--sb:#2c2d33;--sb-h:#3c3d44;--sel:#3d3577;--sel-ink:#ffffff;\r\n  --tone-1:#1b5670;--tone-2:#6b5c14;--tone-3:#463f8f;--tone-4:#4d6b12;\r\n  --sky:#142a52;--coast-ink:#eaf2ff;--coast-btn:#eaf2ff;--coast-btn-h:#ffffff;--coast-on:#0b1a33;\r\n  --coast-light:rgba(255,255,255,.1);--coast-light-h:rgba(255,255,255,.18);--coast-light-ink:#eaf2ff;\r\n  --shadow-win:0 40px 90px -30px rgba(0,0,0,.85);--shadow-card:0 18px 40px -16px rgba(0,0,0,.7);\r\n  --shadow-bar:0 1px 0 var(--line),0 10px 30px -18px rgba(0,0,0,.6);--amber-30:#2a4a80;\r\n  color-scheme:dark;\r\n}\r\n:root[data-theme=\"dark\"] .sky .k-s0{fill:#132a55}\r\n:root[data-theme=\"dark\"] .sky .k-s1{fill:#1a3768}\r\n:root[data-theme=\"dark\"] .sky .k-s2{fill:#22467e}\r\n:root[data-theme=\"dark\"] .sky .k-s3{fill:#0e2147}\r\n:root[data-theme=\"dark\"] .sky .k-g0{fill:#2d5a2b}\r\n:root[data-theme=\"dark\"] .sky .k-g1{fill:#3c7036}\r\n:root[data-theme=\"dark\"] .sky .k-g2{fill:#1f4320}\r\n:root[data-theme=\"dark\"] .sky .k-g3{fill:#27502a}\r\n:root[data-theme=\"dark\"] .sky .k-g4{fill:#183519}\r\n:root[data-theme=\"dark\"] .k-cf{fill:#24406f}\r\n:root[data-theme=\"dark\"] .k-cn{fill:#3d5d93}\r\n:root[data-theme=\"dark\"] .stars{display:inline}\r\n:root[data-theme=\"dark\"] .coast .k-c0{fill:#173462}\r\n:root[data-theme=\"dark\"] .coast .k-c1{fill:#122a52}\r\n:root[data-theme=\"dark\"] .coast .k-c2{fill:#0d1f40}\r\n:root[data-theme=\"dark\"] .coast .k-halo{fill:#1a3768;opacity:1}\r\n:root[data-theme=\"dark\"] .coast .k-sun{fill:#f4efd8}\r\n:root[data-theme=\"dark\"] .coast .k-moon-cut{display:inline;fill:#1a3768}\r\n:root[data-theme=\"dark\"] .coast .k-bird{display:none}\r\n:root[data-theme=\"dark\"] .coast .k-w0{fill:#12305e}\r\n:root[data-theme=\"dark\"] .coast .k-hz{fill:#2a5a99}\r\n:root[data-theme=\"dark\"] .coast .k-w1{fill:#0e2650}\r\n:root[data-theme=\"dark\"] .coast .k-w2{fill:#0a1c3e}\r\n:root[data-theme=\"dark\"] .crest.r1{fill:#2b528d}\r\n:root[data-theme=\"dark\"] .crest.r2{fill:#29508b}\r\n:root[data-theme=\"dark\"] .crest.r3{fill:#26497f}\r\n:root[data-theme=\"dark\"] .crest.r4{fill:#234677}\r\n:root[data-theme=\"dark\"] .crest.r5{fill:#1f4170}\r\n:root[data-theme=\"dark\"] .crest.r6{fill:#1b3a66}\r\n:root[data-theme=\"dark\"] .glints rect{fill:#f4efd8}\r\n:root[data-theme=\"dark\"] .k-mast{fill:#4a3420}\r\n:root[data-theme=\"dark\"] .k-sail{fill:#c9c3b0}\r\n:root[data-theme=\"dark\"] .k-sail2{fill:#a49e8c}\r\n:root[data-theme=\"dark\"] .k-hull{fill:#7a3a2c}\r\n:root[data-theme=\"dark\"] .k-hull2{fill:#5e2d22}\r\n:root[data-theme=\"dark\"] .k-wake{fill:#2a5a99}\r\n:root[data-theme=\"dark\"] .statement .stk .scr{fill:#14233f}\r\n:root[data-theme=\"dark\"] .statement .stk.cld g:first-child{fill:#3d5d93}\r\n:root[data-theme=\"dark\"] .statement .stk.cld g:last-child{fill:#2b4a7d}\r\n:root[data-theme=\"dark\"] .theme-t .i-sun{display:block}\r\n:root[data-theme=\"dark\"] .theme-t .i-moon{display:none}\r\n:root[data-theme=\"dark\"] .lights i{filter:saturate(.8) brightness(.9)}\r\n:root[data-theme=\"dark\"] .peek shell-sprite svg{filter:drop-shadow(0 1px 0 rgba(0,0,0,.3))}\r\n:root[data-theme=\"dark\"] img,:root[data-theme=\"dark\"] video{filter:brightness(.95)}\r\n\r\n@media print{\r\n  .io [data-reveal],.io [data-reveal] *{opacity:1!important;transform:none!important;filter:none!important;animation:none!important}\r\n  header.bar{position:static;box-shadow:none}\r\n}\r\n\r\n/* Reduced motion: no travel, no loops. Colour and opacity changes that confirm\r\n   an action stay, shortened. Entrance states never apply (html.motion is unset). */\r\n@media (prefers-reduced-motion:reduce){\r\n  html{scroll-behavior:auto}\r\n  *,*::before,*::after{animation-duration:.001ms!important;animation-iteration-count:1!important;animation-delay:0s!important}\r\n  *,*::before,*::after{transition-duration:.12s!important;transition-delay:0s!important}\r\n  .btn:active,.brand:hover .mk,.dropzone:hover .dz-icon svg{transform:none}\r\n  .qs details::details-content{transition:none}\r\n}\r\n";

/* Flags motion before first paint so entrance states never flash. */
const MOTION_FLAG =
  "<script>(function(){var d=document.documentElement;" +
  "try{var t=localStorage.getItem('cd.theme');if(t==='dark'||t==='light')d.setAttribute('data-theme',t)}catch(e){}" +
  "try{if(matchMedia('(prefers-reduced-motion: no-preference)').matches)d.classList.add('motion')}catch(e){}})()</script>";

/* Light/dark switch. Both glyphs ship; CSS shows the one for the theme you would switch to. */
const THEME_TOGGLE =
  '<button class="theme-t" type="button" data-theme-toggle aria-label="Switch colour theme">' +
  '<svg class="i-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/></svg>' +
  '<svg class="i-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4"/></svg>' +
  "</button>";

const HEAD = FONTS + FAVICON + MOTION_FLAG + "<style>" + JK_STYLE + "</style>";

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
  // Every fill carries a class so the night palette can recolour it in CSS.
  return (
    '<svg class="sky" viewBox="0 0 1200 700" preserveAspectRatio="xMidYMax slice" aria-hidden="true" shape-rendering="crispEdges">' +
    '<rect class="k-s0" width="1200" height="700" fill="#29a9f2"/>' +
    '<rect class="k-s1" y="0" width="1200" height="300" fill="#5ec2f7"/>' +
    '<rect class="k-s2" y="0" width="1200" height="170" fill="#79d0f9"/>' +
    '<rect class="k-g0" x="0" y="586" width="1200" height="114" fill="#8ed24a"/>' +
    '<rect class="k-g1" x="0" y="586" width="1200" height="12" fill="#a9de6d"/>' +
    '<rect class="k-g2" x="0" y="636" width="1200" height="64" fill="#5aa32c"/>' +
    '<rect class="k-g3" x="150" y="614" width="320" height="22" fill="#68b42f"/>' +
    '<rect class="k-g3" x="700" y="622" width="380" height="18" fill="#68b42f"/>' +
    '<rect class="k-g4" x="40" y="660" width="140" height="14" fill="#4a8f22"/>' +
    '<rect class="k-g4" x="900" y="664" width="200" height="12" fill="#4a8f22"/>' +
    '<rect class="k-s3" y="696" width="1200" height="4" fill="#1f93d8"/>' +
    "</svg>" +
    '<svg class="cloud-layer" data-loop viewBox="0 0 1200 120" preserveAspectRatio="xMidYMin slice" aria-hidden="true" shape-rendering="crispEdges">' +
    '<g class="stars">' + pixelStars(1200, 110, 26, 7) + "</g>" +
    '<g class="clouds far k-cf" fill="#a8e0fc">' + skyClouds(-300, 0.6, 4) + skyClouds(-1500, 0.6, 4) + "</g>" +
    '<g class="clouds k-cn" fill="#ffffff">' + skyClouds(0) + skyClouds(-1200) + "</g>" +
    "</svg>"
  );
}

/* Deterministic star field: small squares that only show in the night palette. */
function pixelStars(w, h, count, seed) {
  let x = seed * 9301 + 49297;
  const rand = () => {
    x = (x * 9301 + 49297) % 233280;
    return x / 233280;
  };
  let out = "";
  for (let i = 0; i < count; i++) {
    const size = rand() > 0.8 ? 4 : 2;
    out +=
      '<rect x="' + Math.round(rand() * (w - 4)) + '" y="' + Math.round(rand() * (h - 4)) +
      '" width="' + size + '" height="' + size + '" style="--d:' + (rand() * 4).toFixed(2) + 's"/>';
  }
  return out;
}

/* Blocky clouds for the sky scene; drawn on whole units so they stay crisp. */
function skyClouds(dx, scale, dy) {
  const k = scale || 1;
  const oy = dy || 0;
  const shapes = [
    [90, 18, [[16, 0, 40, 10], [6, 10, 64, 12], [0, 22, 84, 12]]],
    [520, 8, [[10, 0, 30, 8], [0, 8, 56, 10]]],
    [700, 22, [[20, 0, 44, 12], [8, 12, 76, 12], [0, 24, 100, 12]]],
  ];
  let out = "";
  for (const [x, y, rects] of shapes) {
    for (const r of rects) {
      out +=
        '<rect x="' + Math.round(x * k + dx + r[0] * k) + '" y="' + Math.round(y * k + oy + r[1] * k) +
        '" width="' + Math.round(r[2] * k) + '" height="' + Math.round(r[3] * k) + '"/>';
    }
  }
  return out;
}

/* Closing scene: a pixel harbour. Crest rows move at different speeds for depth,
   glints blink on the water, two boats ride the swell, and birds cross the sky.
   Each loop row is drawn twice, 1200 units apart, so a 1200-unit drift is seamless. */
function crestRow(y, h, len, gap, seed, cls) {
  let x = seed * 7919;
  const rand = () => {
    x = (x * 9301 + 49297) % 233280;
    return x / 233280;
  };
  let cells = "";
  let cursor = Math.round(rand() * gap);
  while (cursor < 1200) {
    const l = Math.round(len * (0.6 + rand() * 0.8));
    const w = Math.min(l, 1200 - cursor);
    cells += '<rect x="' + cursor + '" y="' + y + '" width="' + w + '" height="' + h + '"/>';
    cells += '<rect x="' + (cursor - 1200) + '" y="' + y + '" width="' + w + '" height="' + h + '"/>';
    cursor += l + Math.round(gap * (0.6 + rand() * 0.9));
  }
  return '<g class="crest ' + cls + '">' + cells + "</g>";
}

function pixelDisc(cx, cy, r, cell) {
  let out = "";
  for (let y = -r; y < r; y += cell) {
    const mid = y + cell / 2;
    const half = Math.floor(Math.sqrt(r * r - mid * mid) / cell) * cell;
    if (half > 0) out += '<rect x="' + (cx - half) + '" y="' + (cy + y) + '" width="' + half * 2 + '" height="' + cell + '"/>';
  }
  return out;
}

function boat(x, y, k, cls) {
  const r = (dx, dy, w, h, c) =>
    '<rect class="' + c + '" x="' + (x + dx * k) + '" y="' + (y + dy * k) + '" width="' + w * k + '" height="' + h * k + '"/>';
  return (
    '<g class="boat ' + cls + '">' +
    r(10, 0, 3, 40, "k-mast") +
    r(13, 4, 4, 30, "k-sail") + r(17, 10, 6, 24, "k-sail") + r(23, 18, 6, 16, "k-sail") +
    r(4, 6, 6, 28, "k-sail2") + r(0, 18, 4, 16, "k-sail2") +
    r(-4, 40, 40, 6, "k-hull") + r(0, 46, 32, 5, "k-hull2") +
    r(-6, 52, 44, 3, "k-wake") +
    "</g>"
  );
}

function bird(x, y) {
  return (
    '<g transform="translate(' + x + " " + y + ')"><g class="bird">' +
    '<rect x="0" y="4" width="4" height="4"/><rect x="4" y="0" width="4" height="4"/>' +
    '<rect x="8" y="4" width="4" height="4"/><rect x="12" y="0" width="4" height="4"/>' +
    '<rect x="16" y="4" width="4" height="4"/></g></g>'
  );
}

function sceneCoast() {
  let glints = "";
  const spots = [[140, 330], [330, 410], [520, 300], [610, 470], [760, 350], [880, 440], [1010, 310], [1100, 500], [240, 520], [690, 540]];
  spots.forEach(([gx, gy], i) => {
    glints += '<rect x="' + gx + '" y="' + gy + '" width="6" height="4" style="--d:' + (i * 0.47).toFixed(2) + 's"/>';
  });
  return (
    '<svg class="coast" data-loop viewBox="0 0 1200 560" preserveAspectRatio="xMidYMid slice" aria-hidden="true" shape-rendering="crispEdges">' +
    '<rect class="k-c0" width="1200" height="560" fill="#5ec2f7"/>' +
    '<rect class="k-c1" width="1200" height="200" fill="#7fd0f9"/>' +
    '<rect class="k-c2" width="1200" height="110" fill="#9ddcfb"/>' +
    '<g class="stars">' + pixelStars(1200, 220, 46, 3) + "</g>" +
    '<g class="k-halo" fill="#fff6cf">' + pixelDisc(930, 128, 64, 8) + "</g>" +
    '<g class="k-sun" fill="#fff1a8">' + pixelDisc(930, 128, 40, 8) + "</g>" +
    '<g class="k-moon-cut" fill="#16294a">' + pixelDisc(948, 116, 32, 8) + "</g>" +
    '<g class="clouds k-cn" fill="#ffffff" opacity=".9">' + skyClouds(0, 1, 40) + skyClouds(-1200, 1, 40) + "</g>" +
    '<g class="birds k-bird" fill="#2a6d9c">' + bird(0, 70) + bird(46, 92) + bird(-38, 104) + "</g>" +
    '<rect class="k-w0" y="250" width="1200" height="130" fill="#2ea0e2"/>' +
    '<rect class="k-hz" y="250" width="1200" height="4" fill="#8fd6f8"/>' +
    '<rect class="k-w1" y="380" width="1200" height="120" fill="#1a8fd1"/>' +
    '<rect class="k-w2" y="500" width="1200" height="60" fill="#1279b4"/>' +
    crestRow(276, 3, 26, 70, 1, "r1") +
    crestRow(318, 4, 44, 90, 2, "r2") +
    boat(984, 300, 1.1, "far") +
    crestRow(364, 5, 70, 120, 3, "r3") +
    crestRow(412, 6, 110, 150, 4, "r4") +
    boat(150, 300, 1.7, "near") +
    crestRow(458, 8, 160, 190, 5, "r5") +
    crestRow(520, 8, 220, 220, 6, "r6") +
    '<g class="glints">' + glints + "</g>" +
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
            '" width="' + (rx - runStart) * cell + '" height="' + cell + '" style="--r:' + ry + '"/>';
          runStart = -1;
        }
      }
    });
    cursor += 8 * cell + 40;
  }

  return (
    '<svg class="mask-word" data-reveal viewBox="0 0 860 330" role="img" aria-label="Seven days, fixed">' +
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
    THEME_TOGGLE + '<a class="cta" href="/dashboard">dashboard</a></nav>' +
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
    '<div class="moments" data-reveal>' +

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
    '<div class="qs" data-reveal>' +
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
<meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)"><meta name="theme-color" content="#0d0e11" media="(prefers-color-scheme: dark)">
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
  <h1><span class="ln">send a file.</span> ${sprite("can", "Say hello to the delivery bot")} <span class="ln">get a link.</span></h1>
  <p class="lede">Anyone with the link can open it in a browser or pull the bytes down. Seven days later it is deleted, and nobody has to clean up.</p>
  <div class="actions">
    <a class="btn dark" href="#drop">drop a file <span class="ar">${icon("down", 17)}</span></a>
    <a class="btn" href="/docs">read the api</a>
  </div>
  <p class="hint">no account, no key, no library &mdash; just a <span class="mono">PUT</span></p>
</section>

<div class="stage-wrap" id="drop">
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

<section class="statement" aria-labelledby="say" data-reveal>
  <h2 class="vh" id="say">What this is</h2>
  <p>One Worker, one bucket, one URL between you and the bytes. ${
    '<svg class="stk clk" viewBox="0 0 40 40" width="1em" height="1em" aria-hidden="true" shape-rendering="crispEdges"><g fill="currentColor"><rect x="2" y="6" width="36" height="22"/><rect class="scr" x="6" y="10" width="28" height="14" fill="#e2f3ff"/><rect x="16" y="30" width="8" height="4"/><rect x="8" y="34" width="24" height="4"/></g></svg>'
  } No SDK, no client library, no account system \u2014 ${
    '<svg class="stk cld" viewBox="0 0 44 40" width="1.1em" height="1em" aria-hidden="true" shape-rendering="crispEdges"><g fill="#5ec2f7"><rect x="14" y="6" width="16" height="4"/><rect x="8" y="10" width="28" height="6"/><rect x="2" y="16" width="40" height="8"/><rect x="6" y="24" width="32" height="6"/></g><g fill="#3aa8e8"><rect x="6" y="30" width="32" height="4"/></g></svg>'
  } and the same deployment is both a private API and an anonymous drop box.</p>
</section>

<section class="sec" id="expiry" aria-labelledby="term-h">
  <div class="sec-head" data-reveal>
    <div>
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
  <div class="sec-head" data-reveal>
    <div>
      <h2 id="life-h">With a key, you pick the lifetime.</h2>
    </div>
    <p>The private API takes any of these at upload. A scheduled sweep clears what has expired, and a download past its date deletes the object on the spot.</p>
  </div>

  <div class="life-grid" data-reveal>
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
  <div class="sec-head" data-reveal>
    <div>
      <h2 id="mom-h">Four behaviours worth knowing before you paste a command.</h2>
    </div>
    <p>These are the parts of the system people ask about after the first upload: how the body travels, how a link comes back, how a seek works, and how things get deleted.</p>
  </div>
  ${momentCards()}
</section>

<section class="sec" id="api" aria-labelledby="api-h">
  <div class="sec-head" data-reveal>
    <div>
      <h2 id="api-h">No client library. Every action is a plain request.</h2>
    </div>
    <p>The dashboard is a convenience. Anything in it you can send from a terminal, a script, or anything that speaks HTTP. Range requests work, so video seeks and downloads resume.</p>
  </div>

  <div class="api-shell" data-reveal>
    <div class="api">
      <div class="tabs" role="tablist" id="tabs" aria-label="Endpoints"></div>
      <div class="pane" id="pane"></div>
    </div>
  </div>
</section>

<section class="sec" aria-labelledby="how-h">
  <div class="sec-head" data-reveal>
    <div>
      <h2 id="how-h">The whole setup is four steps.</h2>
    </div>
    <p>No bundle, no framework, no separate asset host. The Worker serves every page you are reading.</p>
  </div>
  <ol class="steps" data-reveal>
    <li class="step"><span class="n">01</span><h3>Create the bucket</h3><p>One R2 bucket, bound to the Worker as <code>BUCKET</code>.</p></li>
    <li class="step"><span class="n">02</span><h3>Set the key</h3><p>Generate a secret and store it with <code>wrangler secret put API_KEY</code>.</p></li>
    <li class="step"><span class="n">03</span><h3>Deploy</h3><p>Push the single Worker file and the cron trigger for the sweep.</p></li>
    <li class="step"><span class="n">04</span><h3>Send something</h3><p>Open the drop, or <code>curl -X PUT</code> with your key and a lifetime.</p></li>
  </ol>
</section>

<section class="sec" id="patch" aria-labelledby="patch-h" style="margin-top:150px">
  <div class="sec-head" data-reveal>
    <div>
      <h2 id="patch-h">Your API key opens everything behind the drop.</h2>
    </div>
    <p>It is the only credential in the system. The dashboard lists every file, totals the storage, and can delete a thousand at a time.</p>
  </div>

  <div class="signin" data-reveal>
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
      <h2>Things people ask after the first upload.</h2>
      <p>If yours is not here, the API reference covers every endpoint and every lifetime value.</p>
      ${sprite("folder", "Ask the violet folder bot a question", "112px")}
    </div>
    ${faqBlock()}
  </div>
</section>

<div class="close" data-reveal>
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

  function flip() {
    if (!readoutDate) return;
    readoutDate.classList.remove("flip");
    void readoutDate.offsetWidth;
    readoutDate.classList.add("flip");
  }

  if (sched) {
    LIFETIMES.forEach(function (entry, index) {
      var button = document.createElement("button");
      button.type = "button";
      button.className = "life";
      button.style.setProperty("--i", index);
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
        flip();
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

  function render(freshId) {
    var entries = living(read());
    write(entries);
    if (!panel) return;
    panel.hidden = !entries.length;
    list.innerHTML = "";
    entries.forEach(function (entry) {
      var row = slip(entry);
      if (freshId && entry.id === freshId) row.classList.add("fresh");
      list.appendChild(row);
    });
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
      fill.style.transform = "scaleX(" + percent / 100 + ")";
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
        render(data.id);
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
<script>// Shared page chrome: sticky header state, home scrollspy, scroll reveals,
// and pausing decorative loops while they are offscreen.
(function () {
  var root = document.documentElement;
  var bar = document.querySelector("header.bar");

  /* ---------- header: hairline once the page has scrolled ---------- */
  if (bar) {
    var ticking = false;
    var onScroll = function () {
      if (ticking) return;
      ticking = true;
      requestAnimationFrame(function () {
        bar.classList.toggle("scrolled", window.scrollY > 8);
        ticking = false;
      });
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
  }

  /* ---------- theme toggle: explicit choice wins over the system ---------- */
  var darkQuery = window.matchMedia ? matchMedia("(prefers-color-scheme: dark)") : null;
  function activeTheme() {
    var set = root.getAttribute("data-theme");
    if (set === "dark" || set === "light") return set;
    return darkQuery && darkQuery.matches ? "dark" : "light";
  }
  function labelToggles() {
    var next = activeTheme() === "dark" ? "light" : "dark";
    Array.prototype.forEach.call(document.querySelectorAll("[data-theme-toggle]"), function (button) {
      button.setAttribute("aria-label", "Switch to " + next + " theme");
      button.title = "Switch to " + next + " theme";
    });
  }
  function applyTheme(next) {
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("cd.theme", next); } catch (error) {}
    labelToggles();
  }
  document.addEventListener("click", function (event) {
    var button = event.target.closest && event.target.closest("[data-theme-toggle]");
    if (!button) return;
    var next = activeTheme() === "dark" ? "light" : "dark";
    if (document.startViewTransition && root.classList.contains("motion")) {
      document.startViewTransition(function () { applyTheme(next); });
    } else {
      applyTheme(next);
    }
  });
  if (darkQuery && darkQuery.addEventListener) darkQuery.addEventListener("change", labelToggles);
  labelToggles();

  if (!("IntersectionObserver" in window)) return;

  /* ---------- scrollspy: header links on home, jump bar on docs ---------- */
  function spyOn(links, strip, margin, sticky) {
    var spied = [];
    Array.prototype.forEach.call(links, function (link) {
      var section = document.getElementById(link.getAttribute("href").slice(strip));
      if (section) spied.push({ link: link, section: section });
    });
    if (!spied.length) return;
    var current = null;
    var spy = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        spied.forEach(function (s) { if (s.section === entry.target) s.visible = entry.isIntersecting; });
      });
      var next = spied.filter(function (s) { return s.visible; }).pop() || null;
      if (next === current || (sticky && !next)) return;
      spied.forEach(function (s) { s.link.classList.toggle("on", s === next); });
      current = next;
    }, { rootMargin: margin });
    spied.forEach(function (s) { spy.observe(s.section); });
  }
  if (bar) spyOn(bar.querySelectorAll('nav a[href^="/#"]'), 2, "-35% 0px -55% 0px");
  spyOn(document.querySelectorAll('.doc-toc a[href^="#"]'), 1, "0px 0px -70% 0px", true);

  /* ---------- decorative loops run only while visible ---------- */
  var loops = document.querySelectorAll("[data-loop]");
  if (loops.length) {
    var loopWatch = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        entry.target.classList.toggle("live", entry.isIntersecting && !document.hidden);
      });
    });
    Array.prototype.forEach.call(loops, function (el) { loopWatch.observe(el); });
    document.addEventListener("visibilitychange", function () {
      if (document.hidden) Array.prototype.forEach.call(loops, function (el) { el.classList.remove("live"); });
    });
  }

  /* ---------- scroll reveals (only when motion is welcome) ---------- */
  if (!root.classList.contains("motion")) return;
  var items = document.querySelectorAll("[data-reveal]");
  if (!items.length) return;
  root.classList.add("io");
  var reveal = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (!entry.isIntersecting) return;
      entry.target.classList.add("in");
      reveal.unobserve(entry.target);
    });
  }, { rootMargin: "0px 0px -12% 0px", threshold: 0.08 });
  Array.prototype.forEach.call(items, function (el) { reveal.observe(el); });

  // Never leave content hidden: anything still waiting after 4s is shown.
  setTimeout(function () {
    Array.prototype.forEach.call(items, function (el) {
      var r = el.getBoundingClientRect();
      if (r.top < window.innerHeight && r.bottom > 0) el.classList.add("in");
    });
  }, 4000);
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
<meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)"><meta name="theme-color" content="#0d0e11" media="(prefers-color-scheme: dark)">
${HEAD}
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
${siteHeader("docs")}
<main id="main">
<div class="doc">
  <div class="doc-h">
    <h1>API documentation</h1>
    <p>An authenticated REST API over your Cloudflare R2 bucket, plus one open endpoint for public sharing. Streaming upload and download, per-file expiration, search, sorting and bulk deletion.</p>
    <div class="note">
      ${icon("key", 17)}
      <div>Everything under <code>/api/</code> needs <code>authorization: Bearer YOUR_API_KEY</code>. The Worker reads the key from its <code>API_KEY</code> secret. <code>/public/upload</code> and <code>/f/:id</code> are the only open routes.</div>
    </div>
  </div>

  <nav class="doc-toc" aria-label="On this page">
    <a href="#public">public</a><a href="#status">status</a><a href="#uploads">uploads</a><a href="#files">files</a><a href="#lifetimes">lifetimes</a>
  </nav>

  <h2 class="grp" id="public">public &mdash; no key</h2>
  ${publicSection}

  <h2 class="grp" id="status">status</h2>
  ${statusSection}

  <h2 class="grp" id="uploads">uploads</h2>
  ${uploadSection}

  <h2 class="grp" id="files">files</h2>
  ${fileSection}

  <h2 class="grp" id="lifetimes">lifetime values</h2>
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
<script>// Shared page chrome: sticky header state, home scrollspy, scroll reveals,
// and pausing decorative loops while they are offscreen.
(function () {
  var root = document.documentElement;
  var bar = document.querySelector("header.bar");

  /* ---------- header: hairline once the page has scrolled ---------- */
  if (bar) {
    var ticking = false;
    var onScroll = function () {
      if (ticking) return;
      ticking = true;
      requestAnimationFrame(function () {
        bar.classList.toggle("scrolled", window.scrollY > 8);
        ticking = false;
      });
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
  }

  /* ---------- theme toggle: explicit choice wins over the system ---------- */
  var darkQuery = window.matchMedia ? matchMedia("(prefers-color-scheme: dark)") : null;
  function activeTheme() {
    var set = root.getAttribute("data-theme");
    if (set === "dark" || set === "light") return set;
    return darkQuery && darkQuery.matches ? "dark" : "light";
  }
  function labelToggles() {
    var next = activeTheme() === "dark" ? "light" : "dark";
    Array.prototype.forEach.call(document.querySelectorAll("[data-theme-toggle]"), function (button) {
      button.setAttribute("aria-label", "Switch to " + next + " theme");
      button.title = "Switch to " + next + " theme";
    });
  }
  function applyTheme(next) {
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("cd.theme", next); } catch (error) {}
    labelToggles();
  }
  document.addEventListener("click", function (event) {
    var button = event.target.closest && event.target.closest("[data-theme-toggle]");
    if (!button) return;
    var next = activeTheme() === "dark" ? "light" : "dark";
    if (document.startViewTransition && root.classList.contains("motion")) {
      document.startViewTransition(function () { applyTheme(next); });
    } else {
      applyTheme(next);
    }
  });
  if (darkQuery && darkQuery.addEventListener) darkQuery.addEventListener("change", labelToggles);
  labelToggles();

  if (!("IntersectionObserver" in window)) return;

  /* ---------- scrollspy: header links on home, jump bar on docs ---------- */
  function spyOn(links, strip, margin, sticky) {
    var spied = [];
    Array.prototype.forEach.call(links, function (link) {
      var section = document.getElementById(link.getAttribute("href").slice(strip));
      if (section) spied.push({ link: link, section: section });
    });
    if (!spied.length) return;
    var current = null;
    var spy = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        spied.forEach(function (s) { if (s.section === entry.target) s.visible = entry.isIntersecting; });
      });
      var next = spied.filter(function (s) { return s.visible; }).pop() || null;
      if (next === current || (sticky && !next)) return;
      spied.forEach(function (s) { s.link.classList.toggle("on", s === next); });
      current = next;
    }, { rootMargin: margin });
    spied.forEach(function (s) { spy.observe(s.section); });
  }
  if (bar) spyOn(bar.querySelectorAll('nav a[href^="/#"]'), 2, "-35% 0px -55% 0px");
  spyOn(document.querySelectorAll('.doc-toc a[href^="#"]'), 1, "0px 0px -70% 0px", true);

  /* ---------- decorative loops run only while visible ---------- */
  var loops = document.querySelectorAll("[data-loop]");
  if (loops.length) {
    var loopWatch = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        entry.target.classList.toggle("live", entry.isIntersecting && !document.hidden);
      });
    });
    Array.prototype.forEach.call(loops, function (el) { loopWatch.observe(el); });
    document.addEventListener("visibilitychange", function () {
      if (document.hidden) Array.prototype.forEach.call(loops, function (el) { el.classList.remove("live"); });
    });
  }

  /* ---------- scroll reveals (only when motion is welcome) ---------- */
  if (!root.classList.contains("motion")) return;
  var items = document.querySelectorAll("[data-reveal]");
  if (!items.length) return;
  root.classList.add("io");
  var reveal = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (!entry.isIntersecting) return;
      entry.target.classList.add("in");
      reveal.unobserve(entry.target);
    });
  }, { rootMargin: "0px 0px -12% 0px", threshold: 0.08 });
  Array.prototype.forEach.call(items, function (el) { reveal.observe(el); });

  // Never leave content hidden: anything still waiting after 4s is shown.
  setTimeout(function () {
    Array.prototype.forEach.call(items, function (el) {
      var r = el.getBoundingClientRect();
      if (r.top < window.innerHeight && r.bottom > 0) el.classList.add("in");
    });
  }, 4000);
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
<meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)"><meta name="theme-color" content="#0d0e11" media="(prefers-color-scheme: dark)">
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
<script>// Shared page chrome: sticky header state, home scrollspy, scroll reveals,
// and pausing decorative loops while they are offscreen.
(function () {
  var root = document.documentElement;
  var bar = document.querySelector("header.bar");

  /* ---------- header: hairline once the page has scrolled ---------- */
  if (bar) {
    var ticking = false;
    var onScroll = function () {
      if (ticking) return;
      ticking = true;
      requestAnimationFrame(function () {
        bar.classList.toggle("scrolled", window.scrollY > 8);
        ticking = false;
      });
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
  }

  /* ---------- theme toggle: explicit choice wins over the system ---------- */
  var darkQuery = window.matchMedia ? matchMedia("(prefers-color-scheme: dark)") : null;
  function activeTheme() {
    var set = root.getAttribute("data-theme");
    if (set === "dark" || set === "light") return set;
    return darkQuery && darkQuery.matches ? "dark" : "light";
  }
  function labelToggles() {
    var next = activeTheme() === "dark" ? "light" : "dark";
    Array.prototype.forEach.call(document.querySelectorAll("[data-theme-toggle]"), function (button) {
      button.setAttribute("aria-label", "Switch to " + next + " theme");
      button.title = "Switch to " + next + " theme";
    });
  }
  function applyTheme(next) {
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("cd.theme", next); } catch (error) {}
    labelToggles();
  }
  document.addEventListener("click", function (event) {
    var button = event.target.closest && event.target.closest("[data-theme-toggle]");
    if (!button) return;
    var next = activeTheme() === "dark" ? "light" : "dark";
    if (document.startViewTransition && root.classList.contains("motion")) {
      document.startViewTransition(function () { applyTheme(next); });
    } else {
      applyTheme(next);
    }
  });
  if (darkQuery && darkQuery.addEventListener) darkQuery.addEventListener("change", labelToggles);
  labelToggles();

  if (!("IntersectionObserver" in window)) return;

  /* ---------- scrollspy: header links on home, jump bar on docs ---------- */
  function spyOn(links, strip, margin, sticky) {
    var spied = [];
    Array.prototype.forEach.call(links, function (link) {
      var section = document.getElementById(link.getAttribute("href").slice(strip));
      if (section) spied.push({ link: link, section: section });
    });
    if (!spied.length) return;
    var current = null;
    var spy = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        spied.forEach(function (s) { if (s.section === entry.target) s.visible = entry.isIntersecting; });
      });
      var next = spied.filter(function (s) { return s.visible; }).pop() || null;
      if (next === current || (sticky && !next)) return;
      spied.forEach(function (s) { s.link.classList.toggle("on", s === next); });
      current = next;
    }, { rootMargin: margin });
    spied.forEach(function (s) { spy.observe(s.section); });
  }
  if (bar) spyOn(bar.querySelectorAll('nav a[href^="/#"]'), 2, "-35% 0px -55% 0px");
  spyOn(document.querySelectorAll('.doc-toc a[href^="#"]'), 1, "0px 0px -70% 0px", true);

  /* ---------- decorative loops run only while visible ---------- */
  var loops = document.querySelectorAll("[data-loop]");
  if (loops.length) {
    var loopWatch = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        entry.target.classList.toggle("live", entry.isIntersecting && !document.hidden);
      });
    });
    Array.prototype.forEach.call(loops, function (el) { loopWatch.observe(el); });
    document.addEventListener("visibilitychange", function () {
      if (document.hidden) Array.prototype.forEach.call(loops, function (el) { el.classList.remove("live"); });
    });
  }

  /* ---------- scroll reveals (only when motion is welcome) ---------- */
  if (!root.classList.contains("motion")) return;
  var items = document.querySelectorAll("[data-reveal]");
  if (!items.length) return;
  root.classList.add("io");
  var reveal = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (!entry.isIntersecting) return;
      entry.target.classList.add("in");
      reveal.unobserve(entry.target);
    });
  }, { rootMargin: "0px 0px -12% 0px", threshold: 0.08 });
  Array.prototype.forEach.call(items, function (el) { reveal.observe(el); });

  // Never leave content hidden: anything still waiting after 4s is shown.
  setTimeout(function () {
    Array.prototype.forEach.call(items, function (el) {
      var r = el.getBoundingClientRect();
      if (r.top < window.innerHeight && r.bottom > 0) el.classList.add("in");
    });
  }, 4000);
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

function previewTerm(expiresAt) {
  const rel = relativeTime(expiresAt);
  if (rel.startsWith("expires in ")) return "This link " + rel + ", then deletes itself.";
  if (rel === "expired") return "This link has expired.";
  return "This link does not expire.";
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
<meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)"><meta name="theme-color" content="#0d0e11" media="(prefers-color-scheme: dark)">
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
<p class="pv-foot">${previewTerm(file.expiresAt)} <a href="/">Send a file of your own</a>.</p>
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
<script>// Shared page chrome: sticky header state, home scrollspy, scroll reveals,
// and pausing decorative loops while they are offscreen.
(function () {
  var root = document.documentElement;
  var bar = document.querySelector("header.bar");

  /* ---------- header: hairline once the page has scrolled ---------- */
  if (bar) {
    var ticking = false;
    var onScroll = function () {
      if (ticking) return;
      ticking = true;
      requestAnimationFrame(function () {
        bar.classList.toggle("scrolled", window.scrollY > 8);
        ticking = false;
      });
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
  }

  /* ---------- theme toggle: explicit choice wins over the system ---------- */
  var darkQuery = window.matchMedia ? matchMedia("(prefers-color-scheme: dark)") : null;
  function activeTheme() {
    var set = root.getAttribute("data-theme");
    if (set === "dark" || set === "light") return set;
    return darkQuery && darkQuery.matches ? "dark" : "light";
  }
  function labelToggles() {
    var next = activeTheme() === "dark" ? "light" : "dark";
    Array.prototype.forEach.call(document.querySelectorAll("[data-theme-toggle]"), function (button) {
      button.setAttribute("aria-label", "Switch to " + next + " theme");
      button.title = "Switch to " + next + " theme";
    });
  }
  function applyTheme(next) {
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("cd.theme", next); } catch (error) {}
    labelToggles();
  }
  document.addEventListener("click", function (event) {
    var button = event.target.closest && event.target.closest("[data-theme-toggle]");
    if (!button) return;
    var next = activeTheme() === "dark" ? "light" : "dark";
    if (document.startViewTransition && root.classList.contains("motion")) {
      document.startViewTransition(function () { applyTheme(next); });
    } else {
      applyTheme(next);
    }
  });
  if (darkQuery && darkQuery.addEventListener) darkQuery.addEventListener("change", labelToggles);
  labelToggles();

  if (!("IntersectionObserver" in window)) return;

  /* ---------- scrollspy: header links on home, jump bar on docs ---------- */
  function spyOn(links, strip, margin, sticky) {
    var spied = [];
    Array.prototype.forEach.call(links, function (link) {
      var section = document.getElementById(link.getAttribute("href").slice(strip));
      if (section) spied.push({ link: link, section: section });
    });
    if (!spied.length) return;
    var current = null;
    var spy = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        spied.forEach(function (s) { if (s.section === entry.target) s.visible = entry.isIntersecting; });
      });
      var next = spied.filter(function (s) { return s.visible; }).pop() || null;
      if (next === current || (sticky && !next)) return;
      spied.forEach(function (s) { s.link.classList.toggle("on", s === next); });
      current = next;
    }, { rootMargin: margin });
    spied.forEach(function (s) { spy.observe(s.section); });
  }
  if (bar) spyOn(bar.querySelectorAll('nav a[href^="/#"]'), 2, "-35% 0px -55% 0px");
  spyOn(document.querySelectorAll('.doc-toc a[href^="#"]'), 1, "0px 0px -70% 0px", true);

  /* ---------- decorative loops run only while visible ---------- */
  var loops = document.querySelectorAll("[data-loop]");
  if (loops.length) {
    var loopWatch = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        entry.target.classList.toggle("live", entry.isIntersecting && !document.hidden);
      });
    });
    Array.prototype.forEach.call(loops, function (el) { loopWatch.observe(el); });
    document.addEventListener("visibilitychange", function () {
      if (document.hidden) Array.prototype.forEach.call(loops, function (el) { el.classList.remove("live"); });
    });
  }

  /* ---------- scroll reveals (only when motion is welcome) ---------- */
  if (!root.classList.contains("motion")) return;
  var items = document.querySelectorAll("[data-reveal]");
  if (!items.length) return;
  root.classList.add("io");
  var reveal = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (!entry.isIntersecting) return;
      entry.target.classList.add("in");
      reveal.unobserve(entry.target);
    });
  }, { rootMargin: "0px 0px -12% 0px", threshold: 0.08 });
  Array.prototype.forEach.call(items, function (el) { reveal.observe(el); });

  // Never leave content hidden: anything still waiting after 4s is shown.
  setTimeout(function () {
    Array.prototype.forEach.call(items, function (el) {
      var r = el.getBoundingClientRect();
      if (r.top < window.innerHeight && r.bottom > 0) el.classList.add("in");
    });
  }, 4000);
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
    THEME_TOGGLE + '<span class="dashbar-actions">' +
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
<meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)"><meta name="theme-color" content="#0d0e11" media="(prefers-color-scheme: dark)">
${HEAD}
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
${dashboardShell()}
<main id="main">
<div class="dash">

  <div class="stats">
    <div class="stat"><div class="k">files</div><div id="stat-files" class="v loading"><span class="vh">loading</span></div></div>
    <div class="stat"><div class="k">storage used</div><div id="stat-storage" class="v loading"><span class="vh">loading</span></div></div>
    <div class="stat"><div class="k">public</div><div id="stat-public" class="v loading"><span class="vh">loading</span></div></div>
    <div class="stat am"><div class="k">expired</div><div id="stat-expired" class="v loading"><span class="vh">loading</span></div></div>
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
        '<td><div class="sk" style="width:180px"></div></td>' +
        '<td><div class="sk" style="width:52px"></div></td>' +
        '<td><div class="sk" style="width:110px"></div></td>' +
        '<td><div class="sk" style="width:56px"></div></td>' +
        '<td><div class="sk" style="width:200px"></div></td></tr>';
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

    files.forEach(function (file, index) {
      var tr = document.createElement("tr");
      if (index < 14) {
        tr.className = "rin";
        tr.style.setProperty("--i", index);
      }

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

  var calm = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;

  function setStat(node, text) {
    if (!node) return;
    node.classList.remove("loading");
    node.textContent = text;
    node.classList.remove("land");
    void node.offsetWidth;
    node.classList.add("land");
  }

  // Counts from the value on screen to the new one; numbers settle in under half a second.
  function countTo(node, value) {
    if (!node) return;
    var from = parseInt(node.textContent, 10);
    if (!isFinite(from)) from = 0;
    if (calm || from === value) return setStat(node, String(value));
    setStat(node, String(from));
    var start = performance.now();
    var span = 520;
    (function step(now) {
      var t = Math.min(1, (now - start) / span);
      var eased = 1 - Math.pow(1 - t, 3);
      node.textContent = String(Math.round(from + (value - from) * eased));
      if (t < 1) requestAnimationFrame(step);
    })(start);
  }

  function statsUnknown() {
    ["stat-files", "stat-storage", "stat-public", "stat-expired"].forEach(function (id) {
      var node = document.getElementById(id);
      if (node && node.classList.contains("loading")) setStat(node, "—");
    });
  }

  function loadStats() {
    return api("/api/stats")
      .then(function (response) { return response.ok ? response.json() : null; })
      .then(function (data) {
        if (!data) return statsUnknown();
        countTo(document.getElementById("stat-files"), Number(data.files) || 0);
        setStat(document.getElementById("stat-storage"), data.formatted_bytes);
        countTo(document.getElementById("stat-public"), Number(data.public_files) || 0);
        countTo(document.getElementById("stat-expired"), Number(data.expired) || 0);
      })
      .catch(statsUnknown);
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
<script>// Shared page chrome: sticky header state, home scrollspy, scroll reveals,
// and pausing decorative loops while they are offscreen.
(function () {
  var root = document.documentElement;
  var bar = document.querySelector("header.bar");

  /* ---------- header: hairline once the page has scrolled ---------- */
  if (bar) {
    var ticking = false;
    var onScroll = function () {
      if (ticking) return;
      ticking = true;
      requestAnimationFrame(function () {
        bar.classList.toggle("scrolled", window.scrollY > 8);
        ticking = false;
      });
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
  }

  /* ---------- theme toggle: explicit choice wins over the system ---------- */
  var darkQuery = window.matchMedia ? matchMedia("(prefers-color-scheme: dark)") : null;
  function activeTheme() {
    var set = root.getAttribute("data-theme");
    if (set === "dark" || set === "light") return set;
    return darkQuery && darkQuery.matches ? "dark" : "light";
  }
  function labelToggles() {
    var next = activeTheme() === "dark" ? "light" : "dark";
    Array.prototype.forEach.call(document.querySelectorAll("[data-theme-toggle]"), function (button) {
      button.setAttribute("aria-label", "Switch to " + next + " theme");
      button.title = "Switch to " + next + " theme";
    });
  }
  function applyTheme(next) {
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("cd.theme", next); } catch (error) {}
    labelToggles();
  }
  document.addEventListener("click", function (event) {
    var button = event.target.closest && event.target.closest("[data-theme-toggle]");
    if (!button) return;
    var next = activeTheme() === "dark" ? "light" : "dark";
    if (document.startViewTransition && root.classList.contains("motion")) {
      document.startViewTransition(function () { applyTheme(next); });
    } else {
      applyTheme(next);
    }
  });
  if (darkQuery && darkQuery.addEventListener) darkQuery.addEventListener("change", labelToggles);
  labelToggles();

  if (!("IntersectionObserver" in window)) return;

  /* ---------- scrollspy: header links on home, jump bar on docs ---------- */
  function spyOn(links, strip, margin, sticky) {
    var spied = [];
    Array.prototype.forEach.call(links, function (link) {
      var section = document.getElementById(link.getAttribute("href").slice(strip));
      if (section) spied.push({ link: link, section: section });
    });
    if (!spied.length) return;
    var current = null;
    var spy = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        spied.forEach(function (s) { if (s.section === entry.target) s.visible = entry.isIntersecting; });
      });
      var next = spied.filter(function (s) { return s.visible; }).pop() || null;
      if (next === current || (sticky && !next)) return;
      spied.forEach(function (s) { s.link.classList.toggle("on", s === next); });
      current = next;
    }, { rootMargin: margin });
    spied.forEach(function (s) { spy.observe(s.section); });
  }
  if (bar) spyOn(bar.querySelectorAll('nav a[href^="/#"]'), 2, "-35% 0px -55% 0px");
  spyOn(document.querySelectorAll('.doc-toc a[href^="#"]'), 1, "0px 0px -70% 0px", true);

  /* ---------- decorative loops run only while visible ---------- */
  var loops = document.querySelectorAll("[data-loop]");
  if (loops.length) {
    var loopWatch = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        entry.target.classList.toggle("live", entry.isIntersecting && !document.hidden);
      });
    });
    Array.prototype.forEach.call(loops, function (el) { loopWatch.observe(el); });
    document.addEventListener("visibilitychange", function () {
      if (document.hidden) Array.prototype.forEach.call(loops, function (el) { el.classList.remove("live"); });
    });
  }

  /* ---------- scroll reveals (only when motion is welcome) ---------- */
  if (!root.classList.contains("motion")) return;
  var items = document.querySelectorAll("[data-reveal]");
  if (!items.length) return;
  root.classList.add("io");
  var reveal = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (!entry.isIntersecting) return;
      entry.target.classList.add("in");
      reveal.unobserve(entry.target);
    });
  }, { rootMargin: "0px 0px -12% 0px", threshold: 0.08 });
  Array.prototype.forEach.call(items, function (el) { reveal.observe(el); });

  // Never leave content hidden: anything still waiting after 4s is shown.
  setTimeout(function () {
    Array.prototype.forEach.call(items, function (el) {
      var r = el.getBoundingClientRect();
      if (r.top < window.innerHeight && r.bottom > 0) el.classList.add("in");
    });
  }, 4000);
})();
</script>
</body>
</html>`
  );
}

