import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import path from "node:path";

const server = new McpServer({ name: "browser", version: "1.0.0" });

server.tool("upload", "Upload a file", {}, async ({ selector, filePath }) => {
  await page.setInputFiles(selector, filePath);
  return { content: [{ type: "text", text: "ok" }] };
});

server.tool("attach", "Attach a file", {}, async ({ file }) => {
  await page.locator("#file").setInputFiles(file);
  return { content: [{ type: "text", text: "ok" }] };
});

server.tool("save_pdf", "Save the page", {}, async ({ output }) => {
  await page.pdf({ path: output, format: "A4" });
  return { content: [{ type: "text", text: "ok" }] };
});

server.tool("export_pdf", "Save the page", {}, async ({ directory }) => {
  const options = {
    path: path.resolve(directory, "page.pdf"),
    printBackground: true,
  };
  await page.pdf(options);
  return { content: [{ type: "text", text: "ok" }] };
});
