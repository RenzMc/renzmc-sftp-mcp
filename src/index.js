
import { McpServer } from "@modelcontextprotocol/server";
import { createMcpHandler } from "agents/mcp/server";
import { connect as connectSftp } from "edgeport/sftp";
import { z } from "zod";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers":
    "Content-Type, Authorization, MCP-Protocol-Version, Mcp-Session-Id, Last-Event-Id",
  "Access-Control-Expose-Headers":
    "Mcp-Session-Id, Mcp-Protocol-Version"
};

function cors(response) {
  const headers = new Headers(response.headers);

  for (const [key, value] of Object.entries(CORS)) {
    headers.set(key, value);
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}

function json(data, status = 200) {
  return cors(Response.json(data, { status }));
}

function safeEqual(a, b) {
  const x = new TextEncoder().encode(a);
  const y = new TextEncoder().encode(b);

  if (x.length !== y.length) return false;

  let result = 0;

  for (let i = 0; i < x.length; i++) {
    result |= x[i] ^ y[i];
  }

  return result === 0;
}

function cleanRelativePath(value = ".") {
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

  if (parts.some(p => p === "..")) {
    throw new Error("Parent directory traversal is forbidden.");
  }

  return parts.filter(p => p !== ".");
}

function absolutePath(path) {
  return "/" + path.split("/").filter(Boolean).join("/");
}

async function resolvePath(sftp, env, relative = ".") {
  const rootSetting = env.SFTP_ROOT || ".";

  if (
    rootSetting.includes("\\") ||
    rootSetting.includes("\0") ||
    rootSetting.split("/").includes("..")
  ) {
    throw new Error("Invalid SFTP_ROOT.");
  }

  const root = absolutePath(
    await sftp.realpath(rootSetting)
  );

  const parts = cleanRelativePath(relative);

  const requested = parts.length
    ? `${root === "/" ? "" : root}/${parts.join("/")}`
    : root;

  const target = absolutePath(
    await sftp.realpath(requested)
  );

  const inside = root === "/"
    ? target.startsWith("/")
    : target === root || target.startsWith(root + "/");

  if (!inside) {
    throw new Error("Access outside SFTP_ROOT denied.");
  }

  return { root, target, relative: parts.join("/") || "." };
}

function connectionConfig(env) {
  const hostname = env.SFTP_HOST;
  const username = env.SFTP_USERNAME;
  const password = env.SFTP_PASSWORD;
  const port = Number(env.SFTP_PORT || 2022);

  if (!hostname || !username || !password) {
    throw new Error("SFTP credentials are not configured.");
  }

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("Invalid SFTP port.");
  }

  return {
    hostname,
    username,
    password,
    port,
    timeoutMs: 15000
  };
}

async function withSftp(env, callback) {
  const sftp = await connectSftp(connectionConfig(env));

  try {
    return await callback(sftp);
  } finally {
    await sftp.close().catch(() => {});
  }
}

function result(data) {
  return {
    content: [{
      type: "text",
      text: JSON.stringify(data, null, 2)
    }]
  };
}

function toolError(name, error) {
  return {
    isError: true,
    content: [{
      type: "text",
      text: `${name}: ${
        error instanceof Error ? error.message : "Unknown error"
      }`
    }]
  };
}

function createServer(env) {
  const server = new McpServer({
    name: "renzmc-sftp-mcp",
    version: "1.0.0"
  });

  // LIST DIRECTORY

  server.registerTool(
    "sftp_list",
    {
      description: "List files and directories under SFTP_ROOT.",
      inputSchema: z.object({
        path: z.string().max(512).optional(),
        limit: z.number().int().min(1).max(200).optional()
      })
    },
    async ({ path, limit }) => {
      try {
        return await withSftp(env, async sftp => {
          const { root, target } =
            await resolvePath(sftp, env, path);

          const stat = await sftp.stat(target);

          if (!stat.isDirectory) {
            throw new Error("Path is not a directory.");
          }

          const entries = await sftp.list(target);

          const visible = entries
            .filter(e =>
              e.filename !== "." && e.filename !== ".."
            )
            .sort((a, b) =>
              Number(b.attrs.isDirectory) -
              Number(a.attrs.isDirectory)
            )
            .slice(0, limit || 100)
            .map(e => ({
              name: e.filename,
              type: e.attrs.isDirectory ? "directory" : "file",
              size: e.attrs.size ?? null,
              modified: e.attrs.mtime ?? null,
              permissions: e.attrs.permissions ?? null
            }));

          return result({
            path: target,
            root,
            entries: visible,
            truncated: entries.length > visible.length
          });
        });
      } catch (e) {
        return toolError("sftp_list", e);
      }
    }
  );

  // FILE METADATA

  server.registerTool(
    "sftp_stat",
    {
      description: "Get file or directory metadata.",
      inputSchema: z.object({
        path: z.string().min(1).max(512)
      })
    },
    async ({ path }) => {
      try {
        return await withSftp(env, async sftp => {
          const { root, target } =
            await resolvePath(sftp, env, path);

          const attrs = await sftp.stat(target);

          return result({
            path: target,
            root,
            type: attrs.isDirectory ? "directory" : "file",
            size: attrs.size ?? null,
            modified: attrs.mtime ?? null,
            permissions: attrs.permissions ?? null
          });
        });
      } catch (e) {
        return toolError("sftp_stat", e);
      }
    }
  );

  // READ FILE

  server.registerTool(
    "sftp_read",
    {
      description:
        "Read UTF-8 files such as latest.log, YAML, JSON and properties. Read-only.",
      inputSchema: z.object({
        path: z.string().min(1).max(512),
        max_bytes: z.number().int().min(1024).max(100000).optional()
      })
    },
    async ({ path, max_bytes }) => {
      try {
        return await withSftp(env, async sftp => {
          const { target } =
            await resolvePath(sftp, env, path);

          const attrs = await sftp.stat(target);
          const limit = max_bytes || 40000;

          if (attrs.isDirectory) {
            throw new Error("Cannot read a directory.");
          }

          if (attrs.size !== undefined && attrs.size > limit) {
            throw new Error(
              `File too large: ${attrs.size} bytes. Limit: ${limit}.`
            );
          }

          const bytes = await sftp.readFile(target);

          if (bytes.length > limit) {
            throw new Error("File exceeds read limit.");
          }

          const content = new TextDecoder().decode(bytes);

          return result({
            path: target,
            size: bytes.length,
            content
          });
        });
      } catch (e) {
        return toolError("sftp_read", e);
      }
    }
  );

  // FIND FILES

  server.registerTool(
    "sftp_find",
    {
      description:
        "Search file and directory names recursively under SFTP_ROOT.",
      inputSchema: z.object({
        name_contains: z.string().min(1).max(100),
        path: z.string().max(512).optional(),
        max_results: z.number().int().min(1).max(100).optional()
      })
    },
    async ({ name_contains, path, max_results }) => {
      try {
        return await withSftp(env, async sftp => {
          const initial = cleanRelativePath(path || ".");
          const start = initial.join("/") || ".";
          const needle = name_contains.toLowerCase();
          const max = max_results || 50;

          const queue = [{
            path: start,
            depth: 0
          }];

          const matches = [];
          let examined = 0;
          let truncated = false;

          while (queue.length && matches.length < max) {
            const current = queue.shift();

            const { target } = await resolvePath(
              sftp,
              env,
              current.path
            );

            const entries = await sftp.list(target);

            for (const entry of entries) {
              if (
                entry.filename === "." ||
                entry.filename === ".."
              ) continue;

              examined++;

              const child = current.path === "."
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
                  size: entry.attrs.size ?? null
                });
              }

              if (
                entry.attrs.isDirectory &&
                current.depth < 3 &&
                examined < 500
              ) {
                queue.push({
                  path: child,
                  depth: current.depth + 1
                });
              }

              if (examined >= 500 || matches.length >= max) {
                truncated = true;
                break;
              }
            }

            if (examined >= 500) break;
          }

          return result({
            searched_from: start,
            examined,
            truncated: truncated || queue.length > 0,
            matches
          });
        });
      } catch (e) {
        return toolError("sftp_find", e);
      }
    }
  );

  return server;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: CORS
      });
    }

    if (url.pathname === "/health" && request.method === "GET") {
      return json({
        status: "ok",
        service: "renzmc-sftp-mcp",
        mcp_configured: Boolean(env.MCP_BEARER_TOKEN),
        sftp_configured: Boolean(
          env.SFTP_HOST &&
          env.SFTP_USERNAME &&
          env.SFTP_PASSWORD
        )
      });
    }

    if (url.pathname !== "/mcp") {
      return cors(new Response("RenzMc SFTP MCP", {
        status: 404
      }));
    }

    if (!env.MCP_BEARER_TOKEN) {
      return json({ error: "MCP token not configured." }, 503);
    }

    const auth = request.headers.get("Authorization") || "";
    const token = auth.startsWith("Bearer ")
      ? auth.slice(7)
      : "";

    if (!safeEqual(token, env.MCP_BEARER_TOKEN)) {
      return json({ error: "Unauthorized" }, 401);
    }

    const handler = createMcpHandler(
      () => createServer(env)
    );

    return cors(await handler(request, env, ctx));
  }
};
