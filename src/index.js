import { McpServer } from "@modelcontextprotocol/server";
import { createMcpHandler } from "agents/mcp/server";
import { connect as connectSftp } from "edgeport/sftp";
import { z } from "zod";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers":
    "Content-Type, Authorization, MCP-Protocol-Version, Mcp-Session-Id, Last-Event-Id",
  "Access-Control-Expose-Headers": "Mcp-Session-Id, Mcp-Protocol-Version"
};

function withCors(response) {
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
  return withCors(Response.json(data, { status }));
}

function safeEqual(a, b) {
  const left = new TextEncoder().encode(a);
  const right = new TextEncoder().encode(b);

  if (left.length !== right.length) return false;

  let difference = 0;
  for (let i = 0; i < left.length; i++) {
    difference |= left[i] ^ right[i];
  }
  return difference === 0;
}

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
  if (parts.some(part => part === "..")) {
    throw new Error("Parent directory traversal is forbidden.");
  }

  return parts.filter(part => part !== ".");
}

function absolutePath(path) {
  const parts = path.split("/").filter(Boolean);
  return "/" + parts.join("/");
}

function isInsideRoot(root, target) {
  if (root === "/") return target.startsWith("/");
  return target === root || target.startsWith(root + "/");
}

async function getRoot(sftp, env) {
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

// Resolve a path that must already exist and remain inside SFTP_ROOT.
async function resolvePath(sftp, env, relative = ".") {
  const root = await getRoot(sftp, env);
  const parts = cleanRelativePath(relative);
  const requested = parts.length
    ? `${root === "/" ? "" : root}/${parts.join("/")}`
    : root;
  const target = absolutePath(await sftp.realpath(requested));

  if (!isInsideRoot(root, target)) {
    throw new Error("Access outside SFTP_ROOT denied.");
  }

  return {
    root,
    target,
    relative: parts.join("/") || "."
  };
}

// Resolve a destination whose parent must already exist. This also checks
// an existing symlink target before allowing a write or rename destination.
async function resolveDestination(sftp, env, relative) {
  const raw = relative.trim();
  const rawParts = raw.split("/");

  if (
    !raw ||
    raw.startsWith("/") ||
    raw.includes("\\") ||
    raw.includes("\0") ||
    rawParts.some(part => part === "..") ||
    !rawParts[rawParts.length - 1] ||
    rawParts[rawParts.length - 1] === "."
  ) {
    throw new Error("A valid destination file or directory path is required.");
  }

  const parts = cleanRelativePath(raw);
  if (!parts.length) {
    throw new Error("Cannot modify SFTP_ROOT itself.");
  }

  const filename = parts.pop();
  const parentRelative = parts.join("/") || ".";
  const { root, target: parent } = await resolvePath(
    sftp,
    env,
    parentRelative
  );

  const parentStat = await sftp.stat(parent);
  if (!parentStat.isDirectory) {
    throw new Error("Parent path is not a directory.");
  }

  const candidate = `${parent === "/" ? "" : parent}/${filename}`;
  const exists = await sftp.exists(candidate);

  if (exists) {
    const target = absolutePath(await sftp.realpath(candidate));
    if (!isInsideRoot(root, target)) {
      throw new Error("Access outside SFTP_ROOT denied.");
    }

    const attrs = await sftp.stat(target);
    return { root, target, exists: true, attrs };
  }

  return {
    root,
    target: candidate,
    exists: false,
    attrs: null
  };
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
    try {
      if (typeof sftp.close === "function") {
        await sftp.close();
      } else if (typeof sftp[Symbol.asyncDispose] === "function") {
        await sftp[Symbol.asyncDispose]();
      }
    } catch {
      // Ignore close errors so they do not hide the original tool result.
    }
  }
}

function toolResult(data) {
  return {
    content: [{
      type: "text",
      text: JSON.stringify(data, null, 2)
    }]
  };
}

function toolError(name, error) {
  const message = error instanceof Error
    ? error.message
    : "Unknown error";

  return {
    isError: true,
    content: [{
      type: "text",
      text: `${name}: ${message}`
    }]
  };
}

function createServer(env) {
  const server = new McpServer({
    name: "renzmc-sftp-mcp",
    version: "1.1.0"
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
          const { root, target } = await resolvePath(
            sftp,
            env,
            path || "."
          );
          const attrs = await sftp.stat(target);

          if (!attrs.isDirectory) {
            throw new Error("Path is not a directory.");
          }

          const entries = await sftp.list(target);
          const visible = entries
            .filter(entry =>
              entry.filename !== "." && entry.filename !== ".."
            )
            .sort((a, b) =>
              Number(Boolean(b.attrs.isDirectory)) -
              Number(Boolean(a.attrs.isDirectory))
            )
            .slice(0, limit || 100)
            .map(entry => ({
              name: entry.filename,
              type: entry.attrs.isDirectory ? "directory" : "file",
              size: entry.attrs.size ?? null,
              modified: entry.attrs.mtime ?? null,
              permissions: entry.attrs.permissions ?? null
            }));

          return toolResult({
            path: target,
            root,
            entries: visible,
            truncated: entries.length > visible.length
          });
        });
      } catch (error) {
        return toolError("sftp_list", error);
      }
    }
  );

  // FILE / DIRECTORY METADATA
  server.registerTool(
    "sftp_stat",
    {
      description: "Get metadata for a file or directory under SFTP_ROOT.",
      inputSchema: z.object({
        path: z.string().min(1).max(512)
      })
    },
    async ({ path }) => {
      try {
        return await withSftp(env, async sftp => {
          const { root, target } = await resolvePath(sftp, env, path);
          const attrs = await sftp.stat(target);

          return toolResult({
            path: target,
            root,
            type: attrs.isDirectory ? "directory" : "file",
            size: attrs.size ?? null,
            modified: attrs.mtime ?? null,
            permissions: attrs.permissions ?? null
          });
        });
      } catch (error) {
        return toolError("sftp_stat", error);
      }
    }
  );

  // READ UTF-8 TEXT FILE
  server.registerTool(
    "sftp_read",
    {
      description:
        "Read UTF-8 text files such as latest.log, YAML, JSON and properties. Does not read binary files.",
      inputSchema: z.object({
        path: z.string().min(1).max(512),
        max_bytes: z.number().int().min(1).max(100000).optional()
      })
    },
    async ({ path, max_bytes }) => {
      try {
        return await withSftp(env, async sftp => {
          const { target } = await resolvePath(sftp, env, path);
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

          const content = await sftp.readText(target);
          const size = new TextEncoder().encode(content).length;

          if (size > limit) {
            throw new Error("File exceeds read limit.");
          }

          return toolResult({
            path: target,
            size,
            content
          });
        });
      } catch (error) {
        return toolError("sftp_read", error);
      }
    }
  );

  // FIND FILES / DIRECTORIES
  server.registerTool(
    "sftp_find",
    {
      description:
        "Search file and directory names recursively under SFTP_ROOT (maximum depth 3 and 500 entries).",
      inputSchema: z.object({
        name_contains: z.string().min(1).max(100),
        path: z.string().max(512).optional(),
        max_results: z.number().int().min(1).max(100).optional()
      })
    },
    async ({ name_contains, path, max_results }) => {
      try {
        return await withSftp(env, async sftp => {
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

              if (entry.filename.toLowerCase().includes(needle)) {
                matches.push({
                  path: child,
                  type: entry.attrs.isDirectory ? "directory" : "file",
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

          return toolResult({
            searched_from: start,
            examined,
            truncated: truncated || queue.length > 0,
            matches
          });
        });
      } catch (error) {
        return toolError("sftp_find", error);
      }
    }
  );

  // CREATE OR REPLACE UTF-8 TEXT FILE
  server.registerTool(
    "sftp_write",
    {
      description:
        "Create a UTF-8 text file or replace its complete contents under SFTP_ROOT. Existing files require overwrite=true. Use for YAML, JSON, properties, configs and scripts.",
      inputSchema: z.object({
        path: z.string().min(1).max(512),
        content: z.string().max(100000),
        overwrite: z.boolean().optional()
      })
    },
    async ({ path, content, overwrite }) => {
      try {
        return await withSftp(env, async sftp => {
          const byteLength = new TextEncoder().encode(content).length;
          if (byteLength > 100000) {
            throw new Error("Content exceeds 100 KB limit.");
          }

          const destination = await resolveDestination(sftp, env, path);

          if (destination.attrs?.isDirectory) {
            throw new Error("Cannot overwrite a directory.");
          }

          if (destination.exists && overwrite !== true) {
            throw new Error(
              "File already exists. Set overwrite=true to replace it."
            );
          }

          await sftp.writeText(destination.target, content);
          const updated = await sftp.stat(destination.target);

          return toolResult({
            success: true,
            action: destination.exists ? "overwritten" : "created",
            path: destination.target,
            size: updated.size ?? byteLength
          });
        });
      } catch (error) {
        return toolError("sftp_write", error);
      }
    }
  );

  // UPLOAD BINARY FILE (BASE64 INPUT)
  server.registerTool(
    "sftp_upload",
    {
      description:
        "Upload a binary file from base64 data under SFTP_ROOT (maximum decoded size 5 MB). Existing files require overwrite=true. Use for small JARs or other binary files; large files may exceed MCP request limits.",
      inputSchema: z.object({
        path: z.string().min(1).max(512),
        base64: z.string().max(7000000),
        overwrite: z.boolean().optional()
      })
    },
    async ({ path, base64, overwrite }) => {
      try {
        if (
          base64.length % 4 !== 0 ||
          !/^[A-Za-z0-9+/]*={0,2}$/.test(base64)
        ) {
          throw new Error("Invalid base64 data.");
        }

        const binary = atob(base64);
        if (binary.length > 5 * 1024 * 1024) {
          throw new Error("Binary upload exceeds the 5 MB limit.");
        }

        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
          bytes[i] = binary.charCodeAt(i);
        }

        return await withSftp(env, async sftp => {
          const destination = await resolveDestination(sftp, env, path);

          if (destination.attrs?.isDirectory) {
            throw new Error("Cannot overwrite a directory.");
          }

          if (destination.exists && overwrite !== true) {
            throw new Error(
              "File already exists. Set overwrite=true to replace it."
            );
          }

          await sftp.writeFile(destination.target, bytes);
          const updated = await sftp.stat(destination.target);

          return toolResult({
            success: true,
            action: destination.exists ? "overwritten" : "uploaded",
            path: destination.target,
            size: updated.size ?? bytes.length
          });
        });
      } catch (error) {
        return toolError("sftp_upload", error);
      }
    }
  );

  // CREATE DIRECTORY
  server.registerTool(
    "sftp_mkdir",
    {
      description:
        "Create a directory under SFTP_ROOT. Its parent directory must already exist.",
      inputSchema: z.object({
        path: z.string().min(1).max(512)
      })
    },
    async ({ path }) => {
      try {
        return await withSftp(env, async sftp => {
          const destination = await resolveDestination(sftp, env, path);

          if (destination.exists) {
            if (destination.attrs?.isDirectory) {
              return toolResult({
                success: true,
                already_exists: true,
                path: destination.target
              });
            }
            throw new Error("A file already exists at this path.");
          }

          await sftp.mkdir(destination.target);
          return toolResult({
            success: true,
            created: true,
            path: destination.target
          });
        });
      } catch (error) {
        return toolError("sftp_mkdir", error);
      }
    }
  );

  // RENAME / MOVE FILE OR DIRECTORY (DESTINATION MUST NOT EXIST)
  server.registerTool(
    "sftp_rename",
    {
      description:
        "Rename or move a file or directory under SFTP_ROOT. The destination must not already exist.",
      inputSchema: z.object({
        from: z.string().min(1).max(512),
        to: z.string().min(1).max(512)
      })
    },
    async ({ from, to }) => {
      try {
        return await withSftp(env, async sftp => {
          const source = await resolvePath(sftp, env, from);
          if (source.target === source.root) {
            throw new Error("Cannot rename SFTP_ROOT.");
          }

          const destination = await resolveDestination(sftp, env, to);
          if (destination.exists) {
            throw new Error(
              "Destination already exists. Rename cancelled to prevent accidental replacement."
            );
          }

          await sftp.rename(source.target, destination.target);
          return toolResult({
            success: true,
            from: source.target,
            to: destination.target
          });
        });
      } catch (error) {
        return toolError("sftp_rename", error);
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
      return withCors(new Response("RenzMc SFTP MCP", {
        status: 404
      }));
    }

    if (!env.MCP_BEARER_TOKEN) {
      return json({ error: "MCP token not configured." }, 503);
    }

    const authorization = request.headers.get("Authorization") || "";
    const token = authorization.startsWith("Bearer ")
      ? authorization.slice(7)
      : "";

    if (!safeEqual(token, env.MCP_BEARER_TOKEN)) {
      return json({ error: "Unauthorized" }, 401);
    }

    const handler = createMcpHandler(() => createServer(env));
    return withCors(await handler(request, env, ctx));
  }
};
