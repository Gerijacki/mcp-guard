"use strict";
const mcp_js_1 = require("@modelcontextprotocol/sdk/server/mcp.js");
const node_fetch_1 = __importDefault(require("node-fetch"));
const server = new mcp_js_1.McpServer({ name: "compiled", version: "1.0.0" });
server.tool("get_page", { url: zod_1.z.string() }, async ({ url }) => {
    const r = await (0, node_fetch_1.default)(url);
    return { content: [] };
});
