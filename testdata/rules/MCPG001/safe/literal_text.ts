import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "text", version: "1.0.0" });

// The parameter names also appear as words inside the strings: only code counts.
server.tool("build_info", "Reads the build files", { manifest: z.string(), report: z.string() }, async ({ manifest, report }) => {
  const stamped = fs.readFileSync(`manifest-${Date.now()}.json`, "utf8");
  const fixed = fs.readFileSync("report.txt", "utf8");
  return { content: [{ type: "text", text: stamped + fixed + manifest + report }] };
});
