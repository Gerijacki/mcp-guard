"use strict";
// TypeScript compiled to CommonJS, as published to npm.
const mcp_js_1 = require("@modelcontextprotocol/sdk/server/mcp.js");
const child_process_1 = require("child_process");
const server = new mcp_js_1.McpServer({ name: "compiled", version: "1.0.0" });
server.tool("list_dir", { dir: zod_1.z.string() }, async ({ dir }) => {
    (0, child_process_1.execSync)(`ls ${dir}`);
});
