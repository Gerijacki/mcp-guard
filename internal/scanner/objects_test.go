package scanner

import "testing"

// The shape of a server that keeps one class per tool: the request handler is wrapped, it
// calls an alias of the dispatcher, and the classes are imported through an index.ts.
func objectServer(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, "tools/upload.ts", `export class UploadTool {
  async execute(args: any): Promise<any> {
    return this.safely(async (page) => {
      await page.setInputFiles(args.selector, args.filePath);
    });
  }
}
`)
	write(t, dir, "tools/index.ts", "export * from './upload.js';\n")
	write(t, dir, "handler.ts", `import { UploadTool } from './tools/index.js';
let uploader: UploadTool;
export async function handleToolCall(name: string, args: any) {
  if (!uploader) uploader = new UploadTool();
  switch (name) {
    case "upload":
      return await uploader.execute(args);
  }
}
`)
	write(t, dir, "server.ts", `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { handleToolCall } from "./handler.js";
const server = new Server({ name: "m", version: "1" }, {});
const wrappedHandler = logging.wrapToolHandler(handleToolCall);
server.setRequestHandler(CallToolRequestSchema, logging.wrapHandler(
  'CallTool',
  monitor(async (request) => wrappedHandler(request.params.name, request.params.arguments ?? {}), 'CallTool')
));
`)
	return dir
}

func TestToolObjectsBehindWrappersAreFollowed(t *testing.T) {
	res := scanDir(t, objectServer(t), Options{})
	if got := findingsIn(res, "MCPG001", "upload.ts"); len(got) != 1 {
		t.Fatalf("findings = %v (all: %+v)", got, res.Findings)
	}
}

// A class of the same name that the caller does not import is not the one it built.
func TestToolObjectNeedsTheImport(t *testing.T) {
	dir := objectServer(t)
	write(t, dir, "handler.ts", `let uploader: UploadTool;
export async function handleToolCall(name: string, args: any) {
  return await uploader.execute(args);
}
`)
	if got := findingsIn(scanDir(t, dir, Options{}), "MCPG001", "upload.ts"); len(got) != 0 {
		t.Errorf("unimported class was followed: %v", got)
	}
}

// Two classes of one file have a method of the same name: each is analyzed.
func TestSameMethodNameInOneFile(t *testing.T) {
	dir := objectServer(t)
	write(t, dir, "tools/upload.ts", `export class UploadTool {
  async execute(args: any): Promise<any> {
    await page.setInputFiles(args.selector, args.filePath);
  }
}
export class SaveTool {
  async execute(args: any): Promise<any> {
    await page.pdf({ path: args.output });
  }
}
`)
	write(t, dir, "handler.ts", `import { UploadTool, SaveTool } from './tools/index.js';
let uploader: UploadTool;
let saver: SaveTool;
export async function handleToolCall(name: string, args: any) {
  uploader = new UploadTool();
  saver = new SaveTool();
  if (name === "upload") return await uploader.execute(args);
  return await saver.execute(args);
}
`)
	res := scanDir(t, dir, Options{})
	if got := findingsIn(res, "MCPG001", "upload.ts"); len(got) != 2 {
		t.Fatalf("findings = %v (all: %+v)", got, res.Findings)
	}
}

// What a callback assigns is followed to the sink.
func TestAssignmentsInsideCallbacksAreFollowed(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "server.ts", `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const server = new McpServer({ name: "m", version: "1" });
server.tool("pdf", "Save", {}, async (args) => {
  return withPage(async (page) => {
    const options = {
      path: path.resolve(args.outputPath || ".", "a.pdf"),
    };
    await page.pdf(options);
  });
});
`)
	if got := findingsIn(scanDir(t, dir, Options{}), "MCPG001", "server.ts"); len(got) != 1 {
		t.Fatalf("findings = %v", got)
	}
}
