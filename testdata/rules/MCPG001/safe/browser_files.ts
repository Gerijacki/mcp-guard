import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import path from "node:path";

const server = new McpServer({ name: "browser", version: "1.0.0" });

// The model picks the element, the server picks the file.
server.tool("upload_logo", "Upload the logo", {}, async ({ selector }) => {
  await page.setInputFiles(selector, "/srv/assets/logo.png");
  return { content: [{ type: "text", text: "ok" }] };
});

// Contents are given inline: no file is read.
server.tool("upload_text", "Upload text", {}, async ({ text }) => {
  await page.setInputFiles("#file", { name: "a.txt", mimeType: "text/plain", buffer: Buffer.from(text) });
  return { content: [{ type: "text", text: "ok" }] };
});

server.tool("save_pdf", "Save the page", {}, async ({ format }) => {
  const options = { path: "/srv/out/page.pdf", format: format };
  await page.pdf(options);
  await page.pdf({ path: "/srv/out/other.pdf", format });
  return { content: [{ type: "text", text: "ok" }] };
});

server.tool("named_pdf", "Save the page", {}, async ({ name }) => {
  await page.pdf({ path: path.join("/srv/out", path.basename(name)) });
  return { content: [{ type: "text", text: "ok" }] };
});
