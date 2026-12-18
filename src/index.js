import { McpServer } from "@modelcontextprotocol/server";
import { createMcpHandler } from "agents/mcp/server";
import {
  AuthorizationError,
  insufficientScope,
  OAuthProvider,
} from "@cloudflare/workers-oauth-provider";
import { connect as connectSftp } from "edgeport/sftp";
import { env } from "cloudflare:workers";
import { z } from "zod";

// ============================================================
// CONFIGURATION
// ============================================================

const BASE_URL = "https://renzmc-sftp-mcp.robbykamil10.workers.dev";
const MCP_RESOURCE = `${BASE_URL}/mcp`;
const RESOURCE_METADATA_URL =
  `${BASE_URL}/.well-known/oauth-protected-resource/mcp`;

const MCP_NAME = "renzmc-sftp-mcp";
const MCP_VERSION = "2.1.0";

const SCOPES = ["sftp:read", "sftp:write"];
const READ_SCOPES = ["sftp:read"];
const WRITE_SCOPES = ["sftp:read", "sftp:write"];

// ============================================================
// SHARED HELPERS
// ============================================================

function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

function safeEqual(a, b) {
  const left = new TextEncoder().encode(String(a));
  const right = new TextEncoder().encode(String(b));

  if (left.length !== right.length) return false;

  let difference = 0;

  for (let i = 0; i < left.length; i++) {
    difference |= left[i] ^ right[i];
  }

  return difference === 0;
}

function escapeHtml(value = "") {
  return String(value).replace(/[&<>"']/g, (character) => {
    const entities = {
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    };

    return entities[character];
  });
}

function htmlResponse(html, headers = {}, status = 200) {
  const responseHeaders = new Headers(headers);

  responseHeaders.set("Content-Type", "text/html; charset=utf-8");
  responseHeaders.set("Cache-Control", "no-store");
  responseHeaders.set("X-Content-Type-Options", "nosniff");
  responseHeaders.set("X-Frame-Options", "DENY");
  responseHeaders.set("Referrer-Policy", "no-referrer");

  responseHeaders.set(
    "Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  );

  return new Response(html, {
    status,
    headers: responseHeaders,
  });
}

function toolResult(data) {
  return {
    content: [
      {
        type: "text",
        text: JSON.stringify(data, null, 2),
      },
    ],
    structuredContent: data,
  };
}

function toolError(name, error) {
  const message =
    error instanceof Error ? error.message : "Unknown error";

  return {
    isError: true,
    content: [
      {
        type: "text",
        text: `${name}: ${message}`,
      },
    ],
  };
}

// ============================================================
// OAUTH TOOL METADATA
// ============================================================

function oauthToolMeta(scopes) {
  return {
    _meta: {
      securitySchemes: [
        {
          type: "oauth2",
          scopes,
        },
      ],
    },
  };
}

function requireScopes(context, requiredScopes) {
  const grantedScopes = context?.http?.authInfo?.scopes;
  const granted = Array.isArray(grantedScopes)
    ? grantedScopes
    : [];

  const missing = requiredScopes.filter(
    (scope) => !granted.includes(scope),
  );

  if (missing.length === 0) {
    return null;
  }

  // MCP clients should receive the complete required scope set.
  const requiredValue = requiredScopes.join(" ");
  const missingValue = missing.join(" ");
  const description =
    `Additional permission required: ${missingValue}`;

  const challenge =
    `Bearer resource_metadata="${RESOURCE_METADATA_URL}", ` +
    `error="insufficient_scope", ` +
    `error_description="${description}", ` +
    `scope="${requiredValue}"`;

  return {
    isError: true,
    content: [
      {
        type: "text",
        text:
          `This tool requires additional authorization: ` +
          `${missingValue}. Reconnect or approve the requested permission in ChatGPT.`,
      },
    ],
    _meta: {
      "mcp/www_authenticate": [challenge],
    },
  };
}

// ============================================================
// PATH SECURITY
// ============================================================

function cleanRelativePath(value = ".") {
  if (typeof value !== "string") {
    throw new Error("Path must be a string.");
  }

  const path = value.trim();

  if (
    !path ||
    path.startsWith("/") ||
    path.includes("\\") ||
    path.includes("\0")
  ) {
    throw new Error("Invalid relative path.");
  }

  const parts = path.split("/").filter(Boolean);

  if (parts.some((part) => part === "..")) {
    throw new Error("Parent directory traversal is forbidden.");
  }

  return parts.filter((part) => part !== ".");
}

function absolutePath(path) {
  const parts = path.split("/").filter(Boolean);
  return `/${parts.join("/")}`;
}

function isInsideRoot(root, target) {
  if (root === "/") {
    return target.startsWith("/");
  }

  return target === root || target.startsWith(`${root}/`);
}

async function getRoot(sftp) {
  const rootSetting = env.SFTP_ROOT || ".";

  if (
    rootSetting.includes("\\") ||
    rootSetting.includes("\0") ||
    rootSetting.split("/").includes("..")
  ) {
    throw new Error("Invalid SFTP_ROOT configuration.");
  }

  return absolutePath(await sftp.realpath(rootSetting));
}

async function resolvePath(sftp, relative = ".") {
  const root = await getRoot(sftp);
  const parts = cleanRelativePath(relative);

  const requested = parts.length
    ? `${root === "/" ? "" : root}/${parts.join("/")}`
    : root;

  const target = absolutePath(
    await sftp.realpath(requested),
  );

  if (!isInsideRoot(root, target)) {
    throw new Error("Access outside SFTP_ROOT denied.");
  }

  return {
    root,
    target,
    relative: parts.join("/") || ".",
  };
}

async function resolveDestination(sftp, relative) {
  if (typeof relative !== "string") {
    throw new Error("Destination path must be a string.");
  }

  const raw = relative.trim();
  const rawParts = raw.split("/");

  if (
    !raw ||
    raw.startsWith("/") ||
    raw.includes("\\") ||
    raw.includes("\0") ||
    rawParts.some((part) => part === "..") ||
    !rawParts[rawParts.length - 1] ||
    rawParts[rawParts.length - 1] === "."
  ) {
    throw new Error(
      "A valid destination file or directory path is required.",
    );
  }

  const parts = cleanRelativePath(raw);

  if (!parts.length) {
    throw new Error("Cannot modify SFTP_ROOT itself.");
  }

  const filename = parts.pop();
  const parentRelative = parts.join("/") || ".";

  const { root, target: parent } = await resolvePath(
    sftp,
    parentRelative,
  );

  const parentStat = await sftp.stat(parent);

  if (!parentStat.isDirectory) {
    throw new Error("Parent path is not a directory.");
  }

  const candidate =
    `${parent === "/" ? "" : parent}/${filename}`;

  const exists = await sftp.exists(candidate);

  if (exists) {
    const target = absolutePath(
      await sftp.realpath(candidate),
    );

    if (!isInsideRoot(root, target)) {
      throw new Error("Access outside SFTP_ROOT denied.");
    }

    return {
      root,
      target,
      exists: true,
      attrs: await sftp.stat(target),
    };
  }

  return {
    root,
    target: candidate,
    exists: false,
    attrs: null,
  };
}

// ============================================================
// SFTP CONNECTION
// ============================================================

function connectionConfig() {
  const hostname = env.SFTP_HOST;
  const username = env.SFTP_USERNAME;
  const password = env.SFTP_PASSWORD;
  const port = Number(env.SFTP_PORT || 2022);

  if (!hostname || !username || !password) {
    throw new Error("SFTP credentials are not configured.");
  }

  if (
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65535
  ) {
    throw new Error("Invalid SFTP port.");
  }

  return {
    hostname,
    username,
    password,
    port,
    timeoutMs: 15000,
  };
}

async function withSftp(callback) {
  const sftp = await connectSftp(connectionConfig());

  try {
    return await callback(sftp);
  } finally {
    try {
      if (typeof sftp.close === "function") {
        await sftp.close();
      } else if (
        typeof sftp[Symbol.asyncDispose] === "function"
      ) {
        await sftp[Symbol.asyncDispose]();
      }
    } catch {
      // Preserve the original operation result or error.
    }
  }
}

// ============================================================
// MCP SERVER + TOOL DEFINITIONS
// ============================================================

function createServer() {
  const server = new McpServer({
    name: MCP_NAME,
    version: MCP_VERSION,
  });

  // ----------------------------------------------------------
  // 1. LIST DIRECTORY
  // ----------------------------------------------------------

  server.registerTool(
    "sftp_list",
    {
      title: "List SFTP directory",
      description:
        "List files and directories under SFTP_ROOT.",
      inputSchema: z.object({
        path: z.string().max(512).optional(),
        limit: z.number().int().min(1).max(200).optional(),
      }),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        openWorldHint: false,
      },
      ...oauthToolMeta(READ_SCOPES),
    },
    async ({ path, limit }, context) => {
      const denied = requireScopes(context, READ_SCOPES);
      if (denied) return denied;

      try {
        return await withSftp(async (sftp) => {
          const { root, target } = await resolvePath(
            sftp,
            path || ".",
          );

          const attrs = await sftp.stat(target);

          if (!attrs.isDirectory) {
            throw new Error("Path is not a directory.");
          }

          const entries = await sftp.list(target);

          const visible = entries
            .filter(
              (entry) =>
                entry.filename !== "." &&
                entry.filename !== "..",
            )
            .sort(
              (a, b) =>
                Number(Boolean(b.attrs.isDirectory)) -
                Number(Boolean(a.attrs.isDirectory)),
            )
            .slice(0, limit || 100)
            .map((entry) => ({
              name: entry.filename,
              type: entry.attrs.isDirectory
                ? "directory"
                : "file",
              size: entry.attrs.size ?? null,
              modified: entry.attrs.mtime ?? null,
              permissions: entry.attrs.permissions ?? null,
            }));

          return toolResult({
            path: target,
            root,
            entries: visible,
            truncated: entries.length > visible.length,
          });
        });
      } catch (error) {
        return toolError("sftp_list", error);
      }
    },
  );

  // ----------------------------------------------------------
  // 2. FILE / DIRECTORY METADATA
  // ----------------------------------------------------------

  server.registerTool(
    "sftp_stat",
    {
      title: "Get SFTP file metadata",
      description:
        "Get metadata for a file or directory under SFTP_ROOT.",
      inputSchema: z.object({
        path: z.string().min(1).max(512),
      }),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        openWorldHint: false,
      },
      ...oauthToolMeta(READ_SCOPES),
    },
    async ({ path }, context) => {
      const denied = requireScopes(context, READ_SCOPES);
      if (denied) return denied;

      try {
        return await withSftp(async (sftp) => {
          const { root, target } = await resolvePath(
            sftp,
            path,
          );

          const attrs = await sftp.stat(target);

          return toolResult({
            path: target,
            root,
            type: attrs.isDirectory
              ? "directory"
              : "file",
            size: attrs.size ?? null,
            modified: attrs.mtime ?? null,
            permissions: attrs.permissions ?? null,
          });
        });
      } catch (error) {
        return toolError("sftp_stat", error);
      }
    },
  );

  // ----------------------------------------------------------
  // 3. READ UTF-8 TEXT FILE
  // ----------------------------------------------------------

  server.registerTool(
    "sftp_read",
    {
      title: "Read SFTP text file",
      description:
        "Read UTF-8 text files such as latest.log, YAML, JSON and properties. Does not read binary files.",
      inputSchema: z.object({
        path: z.string().min(1).max(512),
        max_bytes: z.number().int().min(1).max(100000).optional(),
      }),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        openWorldHint: false,
      },
      ...oauthToolMeta(READ_SCOPES),
    },
    async ({ path, max_bytes }, context) => {
      const denied = requireScopes(context, READ_SCOPES);
      if (denied) return denied;

      try {
        return await withSftp(async (sftp) => {
          const { target } = await resolvePath(sftp, path);
          const attrs = await sftp.stat(target);
          const limit = max_bytes || 40000;

          if (attrs.isDirectory) {
            throw new Error("Cannot read a directory.");
          }

          if (
            attrs.size !== undefined &&
            attrs.size > limit
          ) {
            throw new Error(
              `File too large: ${attrs.size} bytes. Limit: ${limit}.`,
            );
          }

          const content = await sftp.readText(target);
          const size = new TextEncoder().encode(content).length;

          if (size > limit) {
            throw new Error("File exceeds read limit.");
          }

          return toolResult({
            path: target,
            size,
            content,
          });
        });
      } catch (error) {
        return toolError("sftp_read", error);
      }
    },
  );

  // ----------------------------------------------------------
  // 4. FIND FILES / DIRECTORIES
  // ----------------------------------------------------------

  server.registerTool(
    "sftp_find",
    {
      title: "Find SFTP files",
      description:
        "Search file and directory names recursively under SFTP_ROOT (maximum depth 3 and 500 entries).",
      inputSchema: z.object({
        name_contains: z.string().min(1).max(100),
        path: z.string().max(512).optional(),
        max_results: z.number().int().min(1).max(100).optional(),
      }),
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        openWorldHint: false,
      },
      ...oauthToolMeta(READ_SCOPES),
    },
    async (
      { name_contains, path, max_results },
      context,
    ) => {
      const denied = requireScopes(context, READ_SCOPES);
      if (denied) return denied;

      try {
        return await withSftp(async (sftp) => {
          const startParts = cleanRelativePath(path || ".");
          const start = startParts.join("/") || ".";
          const needle = name_contains.toLowerCase();
          const max = max_results || 50;

          const queue = [{ path: start, depth: 0 }];
          const matches = [];

          let examined = 0;
          let truncated = false;

          while (queue.length && matches.length < max) {
            const current = queue.shift();
            const { target } = await resolvePath(
              sftp,
              current.path,
            );

            const entries = await sftp.list(target);

            for (const entry of entries) {
              if (
                entry.filename === "." ||
                entry.filename === ".."
              ) {
                continue;
              }

              examined++;

              const child =
                current.path === "."
                  ? entry.filename
                  : `${current.path}/${entry.filename}`;

              if (
                entry.filename.toLowerCase().includes(needle)
              ) {
                matches.push({
                  path: child,
                  type: entry.attrs.isDirectory
                    ? "directory"
                    : "file",
                  size: entry.attrs.size ?? null,
                });
              }

              if (
                entry.attrs.isDirectory &&
                current.depth < 3 &&
                examined < 500
              ) {
                queue.push({
                  path: child,
                  depth: current.depth + 1,
                });
              }

              if (examined >= 500 || matches.length >= max) {
                truncated = true;
                break;
              }
            }

            if (examined >= 500) break;
          }

          return toolResult({
            searched_from: start,
            examined,
            truncated: truncated || queue.length > 0,
            matches,
          });
        });
      } catch (error) {
        return toolError("sftp_find", error);
      }
    },
  );

  // ----------------------------------------------------------
  // 5. CREATE / REPLACE UTF-8 TEXT FILE
  // ----------------------------------------------------------

  server.registerTool(
    "sftp_write",
    {
      title: "Write SFTP text file",
      description:
        "Create a UTF-8 text file or replace its complete contents under SFTP_ROOT. Existing files require overwrite=true. Use for YAML, JSON, properties, configs and scripts.",
      inputSchema: z.object({
        path: z.string().min(1).max(512),
        content: z.string().max(100000),
        overwrite: z.boolean().optional(),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: false,
      },
      ...oauthToolMeta(WRITE_SCOPES),
    },
    async ({ path, content, overwrite }, context) => {
      const denied = requireScopes(context, WRITE_SCOPES);
      if (denied) return denied;

      try {
        return await withSftp(async (sftp) => {
          const byteLength =
            new TextEncoder().encode(content).length;

          if (byteLength > 100000) {
            throw new Error("Content exceeds 100 KB limit.");
          }

          const destination = await resolveDestination(
            sftp,
            path,
          );

          if (destination.attrs?.isDirectory) {
            throw new Error("Cannot overwrite a directory.");
          }

          if (destination.exists && overwrite !== true) {
            throw new Error(
              "File already exists. Set overwrite=true to replace it.",
            );
          }

          await sftp.writeText(destination.target, content);

          const updated = await sftp.stat(destination.target);

          return toolResult({
            success: true,
            action: destination.exists
              ? "overwritten"
              : "created",
            path: destination.target,
            size: updated.size ?? byteLength,
          });
        });
      } catch (error) {
        return toolError("sftp_write", error);
      }
    },
  );

  // ----------------------------------------------------------
  // 6. UPLOAD BINARY FILE
  // ----------------------------------------------------------

  server.registerTool(
    "sftp_upload",
    {
      title: "Upload SFTP binary file",
      description:
        "Upload a binary file from base64 data under SFTP_ROOT (maximum decoded size 5 MB). Existing files require overwrite=true.",
      inputSchema: z.object({
        path: z.string().min(1).max(512),
        base64: z.string().max(7000000),
        overwrite: z.boolean().optional(),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: false,
      },
      ...oauthToolMeta(WRITE_SCOPES),
    },
    async ({ path, base64, overwrite }, context) => {
      const denied = requireScopes(context, WRITE_SCOPES);
      if (denied) return denied;

      try {
        if (
          base64.length % 4 !== 0 ||
          !/^[A-Za-z0-9+/]*={0,2}$/.test(base64)
        ) {
          throw new Error("Invalid base64 data.");
        }

        const binary = atob(base64);

        if (binary.length > 5 * 1024 * 1024) {
          throw new Error(
            "Binary upload exceeds the 5 MB limit.",
          );
        }

        const bytes = new Uint8Array(binary.length);

        for (let i = 0; i < binary.length; i++) {
          bytes[i] = binary.charCodeAt(i);
        }

        return await withSftp(async (sftp) => {
          const destination = await resolveDestination(
            sftp,
            path,
          );

          if (destination.attrs?.isDirectory) {
            throw new Error("Cannot overwrite a directory.");
          }

          if (destination.exists && overwrite !== true) {
            throw new Error(
              "File already exists. Set overwrite=true to replace it.",
            );
          }

          await sftp.writeFile(destination.target, bytes);

          const updated = await sftp.stat(destination.target);

          return toolResult({
            success: true,
            action: destination.exists
              ? "overwritten"
              : "uploaded",
            path: destination.target,
            size: updated.size ?? bytes.length,
          });
        });
      } catch (error) {
        return toolError("sftp_upload", error);
      }
    },
  );

  // ----------------------------------------------------------
  // 7. CREATE DIRECTORY
  // ----------------------------------------------------------

  server.registerTool(
    "sftp_mkdir",
    {
      title: "Create SFTP directory",
      description:
        "Create a directory under SFTP_ROOT. Its parent directory must already exist.",
      inputSchema: z.object({
        path: z.string().min(1).max(512),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
      ...oauthToolMeta(WRITE_SCOPES),
    },
    async ({ path }, context) => {
      const denied = requireScopes(context, WRITE_SCOPES);
      if (denied) return denied;

      try {
        return await withSftp(async (sftp) => {
          const destination = await resolveDestination(
            sftp,
            path,
          );

          if (destination.exists) {
            if (destination.attrs?.isDirectory) {
              return toolResult({
                success: true,
                already_exists: true,
                path: destination.target,
              });
            }

            throw new Error(
              "A file already exists at this path.",
            );
          }

          await sftp.mkdir(destination.target);

          return toolResult({
            success: true,
            created: true,
            path: destination.target,
          });
        });
      } catch (error) {
        return toolError("sftp_mkdir", error);
      }
    },
  );

  // ----------------------------------------------------------
  // 8. RENAME / MOVE
  // ----------------------------------------------------------

  server.registerTool(
    "sftp_rename",
    {
      title: "Rename or move SFTP item",
      description:
        "Rename or move a file or directory under SFTP_ROOT. The destination must not already exist.",
      inputSchema: z.object({
        from: z.string().min(1).max(512),
        to: z.string().min(1).max(512),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: false,
      },
      ...oauthToolMeta(WRITE_SCOPES),
    },
    async ({ from, to }, context) => {
      const denied = requireScopes(context, WRITE_SCOPES);
      if (denied) return denied;

      try {
        return await withSftp(async (sftp) => {
          const source = await resolvePath(sftp, from);

          if (source.target === source.root) {
            throw new Error("Cannot rename SFTP_ROOT.");
          }

          const destination = await resolveDestination(
            sftp,
            to,
          );

          if (destination.exists) {
            throw new Error(
              "Destination already exists. Rename cancelled to prevent accidental replacement.",
            );
          }

          await sftp.rename(
            source.target,
            destination.target,
          );

          return toolResult({
            success: true,
            from: source.target,
            to: destination.target,
          });
        });
      } catch (error) {
        return toolError("sftp_rename", error);
      }
    },
  );

  return server;
}

// Create the MCP handler once at module scope.
const mcpHandler = createMcpHandler(createServer);

// ============================================================
// OAUTH CONSENT PAGE
// ============================================================

function consentPage(details, handle, errorMessage = "") {
  const clientName = escapeHtml(
    details.clientName || "Unknown application",
  );

  const clientDomain = details.clientDomain
    ? escapeHtml(details.clientDomain)
    : "Unverified client domain";

  const redirectHost = escapeHtml(
    details.redirectHost || "Unknown destination",
  );

  const requestedScopes = Array.isArray(details.scope)
    ? details.scope
    : [];

  const scopeHtml = requestedScopes.length
    ? requestedScopes
        .map((scope) => `<li>${escapeHtml(scope)}</li>`)
        .join("")
    : "<li>No additional scopes</li>";

  const scopeInputs = requestedScopes
    .map(
      (scope) =>
        `<input type="hidden" name="scope" value="${escapeHtml(scope)}">`,
    )
    .join("");

  const errorHtml = errorMessage
    ? `<p class="error">${escapeHtml(errorMessage)}</p>`
    : "";

  const loopbackWarning = details.redirectIsLoopback
    ? '<p class="warning">This application redirects to a local device.</p>'
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Authorize RenzMc SFTP</title>
  <style>
    * { box-sizing: border-box; }

    body {
      min-height: 100vh;
      margin: 0;
      padding: 24px;
      display: grid;
      place-items: center;
      background: #101114;
      color: #f4f4f5;
      font-family: Arial, sans-serif;
    }

    main {
      width: 100%;
      max-width: 440px;
      padding: 28px;
      background: #191b20;
      border: 1px solid #30333b;
      border-radius: 16px;
    }

    h1 {
      margin-top: 0;
      font-size: 24px;
    }

    p {
      color: #b8bbc4;
      line-height: 1.6;
      overflow-wrap: anywhere;
    }

    ul {
      padding-left: 22px;
      color: #ddd;
    }

    li {
      margin: 8px 0;
    }

    label {
      display: block;
      margin-bottom: 8px;
      font-weight: bold;
    }

    input[type="password"] {
      width: 100%;
      padding: 13px;
      margin-bottom: 18px;
      color: white;
      background: #101114;
      border: 1px solid #41444d;
      border-radius: 8px;
    }

    button {
      padding: 12px 16px;
      border: 0;
      border-radius: 8px;
      font-weight: bold;
      cursor: pointer;
    }

    .approve {
      color: #111;
      background: #fff;
    }

    .deny {
      margin-left: 6px;
      color: #fff;
      background: #383a42;
    }

    .error {
      padding: 10px;
      color: #ffc5c5;
      background: #451f25;
      border-radius: 8px;
    }

    .warning {
      padding: 10px;
      color: #ffe3a3;
      background: #40341c;
      border-radius: 8px;
    }

    .muted {
      font-size: 12px;
      color: #8e929c;
    }
  </style>
</head>
<body>
  <main>
    <h1>RenzMc SFTP</h1>

    <p>
      <strong>${clientName}</strong>
      is requesting access to your SFTP server.
    </p>

    <p>Client domain: ${clientDomain}</p>

    <p>
      Authorization redirect destination:
      ${redirectHost}
    </p>

    ${loopbackWarning}

    <p>Requested permissions:</p>

    <ul>${scopeHtml}</ul>

    ${errorHtml}

    <form method="POST" action="/authorize">
      <input
        type="hidden"
        name="handle"
        value="${escapeHtml(handle)}"
      >

      ${scopeInputs}

      <label for="password">
        MCP owner password
      </label>

      <input
        id="password"
        name="access_password"
        type="password"
        autocomplete="current-password"
        required
      >

      <button
        class="approve"
        type="submit"
        name="decision"
        value="approve"
      >
        Authorize
      </button>

      <button
        class="deny"
        type="submit"
        name="decision"
        value="deny"
      >
        Deny
      </button>
    </form>

    <p class="muted">
      Only authorize applications you trust.
    </p>
  </main>
</body>
</html>`;
}

// ============================================================
// OAUTH AUTHORIZATION HANDLER
// ============================================================

async function handleAuthorization(request, workerEnv) {
  const oauth = workerEnv.OAUTH_PROVIDER;

  try {
    // GET: Start OAuth authorization and show consent page.
    if (request.method === "GET") {
      const authRequest = await oauth.parseAuthRequest(request);
      const details = await oauth.describeConsent(authRequest);
      const consent = await oauth.beginConsent(authRequest);

      return htmlResponse(
        consentPage(details, consent.handle),
        consent.headers,
      );
    }

    // POST: Verify owner password and approve or deny.
    if (request.method === "POST") {
      const form = await request.formData();

      const handle = String(form.get("handle") || "");
      const decision = String(
        form.get("decision") || "",
      );

      if (!handle) {
        return new Response(
          "Invalid authorization request.",
          { status: 400 },
        );
      }

      if (decision !== "approve") {
        const denied = await oauth.denyConsent(
          request,
          handle,
        );

        return new Response(null, {
          status: 302,
          headers: denied.headers,
        });
      }

      const suppliedPassword = String(
        form.get("access_password") || "",
      );

      const expectedPassword = workerEnv.MCP_LOGIN_PASSWORD;

      if (!expectedPassword) {
        return new Response(
          "MCP_LOGIN_PASSWORD is not configured.",
          { status: 503 },
        );
      }

      if (!safeEqual(suppliedPassword, expectedPassword)) {
        return htmlResponse(
          "<!doctype html><html><head><meta charset=\"utf-8\"><title>Authorization failed</title></head><body><h2>Incorrect password</h2><p>Authorization was not approved. Return to ChatGPT and restart the connection.</p></body></html>",
          {},
          401,
        );
      }

      const approved = await oauth.approveConsent(
        request,
        handle,
        {
          scope: form.getAll("scope").map(String),
        },
      );

      const { redirectTo } =
        await oauth.completeAuthorization({
          request: approved.request,
          userId: "renzmc-owner",
          metadata: {},
          scope: approved.request.scope,
          props: {
            userId: "renzmc-owner",
          },
        });

      approved.headers.set("Location", redirectTo);

      return new Response(null, {
        status: 302,
        headers: approved.headers,
      });
    }

    return new Response("Method not allowed.", {
      status: 405,
      headers: {
        Allow: "GET, POST",
      },
    });
  } catch (error) {
    if (error instanceof AuthorizationError) {
      if (error.redirectTo) {
        return Response.redirect(error.redirectTo, 302);
      }

      return new Response(
        error.description || "Invalid OAuth request.",
        {
          status: 400,
          headers: {
            "Cache-Control": "no-store",
          },
        },
      );
    }

    return new Response(
      "OAuth authorization failed. Restart the connection and try again.",
      {
        status: 500,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
        },
      },
    );
  }
}

// ============================================================
// DEFAULT HANDLER
// ============================================================

const defaultHandler = {
  async fetch(request, workerEnv) {
    const url = new URL(request.url);

    if (url.pathname === "/authorize") {
      return handleAuthorization(request, workerEnv);
    }

    if (
      url.pathname === "/health" &&
      request.method === "GET"
    ) {
      return json({
        status: "ok",
        service: MCP_NAME,
        version: MCP_VERSION,
        authentication: "OAuth 2.1 + PKCE S256",
        oauth_configured: Boolean(
          workerEnv.MCP_LOGIN_PASSWORD,
        ),
        sftp_configured: Boolean(
          workerEnv.SFTP_HOST &&
          workerEnv.SFTP_USERNAME &&
          workerEnv.SFTP_PASSWORD,
        ),
        tools: [
          "sftp_list",
          "sftp_stat",
          "sftp_read",
          "sftp_find",
          "sftp_write",
          "sftp_upload",
          "sftp_mkdir",
          "sftp_rename",
        ],
      });
    }

    if (
      url.pathname === "/" &&
      request.method === "GET"
    ) {
      return json({
        name: MCP_NAME,
        version: MCP_VERSION,
        description: "RenzMc SFTP MCP Server",
        transport: "Streamable HTTP",
        endpoint: "/mcp",
        authentication: "OAuth 2.1 + PKCE S256",
        oauth: {
          authorize: "/authorize",
          token: "/oauth/token",
          registration: "/oauth/register",
        },
      });
    }

    return new Response("Not Found", { status: 404 });
  },
};

// ============================================================
// OAUTH PROVIDER
// ============================================================

export default new OAuthProvider({
  apiRoute: "/mcp",

  apiHandler: {
    fetch(request, workerEnv, ctx) {
      if (!ctx.auth.scope.includes("sftp:read")) {
        return insufficientScope(
          ctx.auth,
          ["sftp:read"],
        );
      }

      return mcpHandler(request, workerEnv, ctx);
    },
  },

  defaultHandler,

  authorizeEndpoint: "/authorize",
  tokenEndpoint: "/oauth/token",
  clientRegistrationEndpoint: "/oauth/register",

  scopesSupported: SCOPES,

  // Minimum scope required for basic MCP access.
  requiredScopes: ["sftp:read"],

  // ChatGPT uses DCR, not CIMD.
  clientIdMetadataDocumentEnabled: false,

  resourceMetadata: {
    resource: MCP_RESOURCE,
    authorization_servers: [BASE_URL],
  },
});
