export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (url.pathname === "/health") {
      return Response.json({
        status: "ok",
        service: "renzmc-sftp-mcp"
      });
    }

    return new Response(
      "RenzMc SFTP MCP Worker is online."
    );
  }
};
