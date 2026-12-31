package scanner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Gerijacki/mcp-guard/internal/rules"
)

// A hand-written server is usually split: the HTTP handler in one file, the JSON-RPC
// dispatch in another, the guards in a third.
func TestHandWrittenServerAcrossFiles(t *testing.T) {
	dispatch := `export const catalog = [{ name: "lookup", inputSchema: { type: "object" } }];
export function dispatch(method: string) {
  switch (method) {
    case "tools/list":
      return { tools: catalog };
    case "tools/call":
      return { content: [] };
  }
}
`
	handler := func(imports, guard string) string {
		return `import type { VercelRequest, VercelResponse } from "@vercel/node";
import { dispatch } from "./_lib/mcp.js";
` + imports + `
export default async function handler(req: VercelRequest, res: VercelResponse) {
` + guard + `
  res.status(200).json(dispatch(req.body.method));
}
`
	}
	const guardImport = `import { rejectForeign } from "./_lib/guard.js";`
	const guardCall = `  if (rejectForeign(req)) return res.status(403).end();`
	originGuard := `export function rejectForeign(req: any) {
  return req.headers["sec-fetch-site"] === "cross-site";
}
`
	tests := []struct {
		name  string
		files map[string]string
		want  int
	}{
		{"no guard", map[string]string{"api/mcp.ts": handler("", ""), "api/_lib/mcp.ts": dispatch}, 1},
		{"the word in a CORS header list", map[string]string{
			"api/mcp.ts":      handler("", `  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");`),
			"api/_lib/mcp.ts": dispatch}, 1},
		{"the word as a key of a data file", map[string]string{
			"api/mcp.ts":        handler(`import { texts } from "./_lib/texts.js";`, ""),
			"api/_lib/mcp.ts":   dispatch,
			"api/_lib/texts.ts": "export const texts = { auth: \"Auth\", apiKey: \"API key\" };\n"}, 1},
		{"auth middleware", map[string]string{
			"api/mcp.ts":        handler(guardImport, `  await requireAuth(req, rejectForeign);`),
			"api/_lib/mcp.ts":   dispatch,
			"api/_lib/guard.ts": "export const rejectForeign = 1;\n"}, 0},
		{"token verification", map[string]string{
			"api/mcp.ts":      handler("", `  if (!(await verifyAccessToken(req))) return res.status(401).end();`),
			"api/_lib/mcp.ts": dispatch}, 0},
		{"listening on every interface, which MCPG008 sees for SDK transports only", map[string]string{
			"src/main.ts": "import express from \"express\";\nimport { dispatch } from \"./mcp.js\";\n\nconst app = express();\napp.post(\"/mcp\", (req, res) => res.json(dispatch(req.body.method)));\napp.listen(3000, () => {});\n",
			"src/mcp.ts":  dispatch}, 1},
		{"host of an outgoing URL", map[string]string{
			"api/mcp.ts":      handler("", `  if (new URL(req.body.url).hostname === "localhost") return res.status(400).end();`),
			"api/_lib/mcp.ts": dispatch}, 1},
		{"request hostname", map[string]string{
			"api/mcp.ts":      handler("", `  if (req.hostname !== "app.example.com") return res.status(403).end();`),
			"api/_lib/mcp.ts": dispatch}, 0},
		{"credential header read", map[string]string{
			"api/mcp.ts":      handler("", `  if (req.headers["x-api-key"] !== process.env.T) return res.status(401).end();`),
			"api/_lib/mcp.ts": dispatch}, 0},
		{"origin guard imported", map[string]string{
			"api/mcp.ts": handler(guardImport, guardCall), "api/_lib/mcp.ts": dispatch, "api/_lib/guard.ts": originGuard}, 0},
		{"auth imported", map[string]string{
			"api/mcp.ts":        handler(guardImport, guardCall),
			"api/_lib/mcp.ts":   dispatch,
			"api/_lib/guard.ts": "export const rejectForeign = (req: any) => req.headers.authorization !== `Bearer ${process.env.T}`;\n"}, 0},
		{"guard behind a path alias", map[string]string{
			"api/mcp.ts": handler(`import { rejectForeign } from "@/lib/guard";`, guardCall), "api/_lib/mcp.ts": dispatch}, 0},
		{"guard file not scanned", map[string]string{
			"api/mcp.ts": handler(guardImport, guardCall), "api/_lib/mcp.ts": dispatch}, 0},
		{"suppressed", map[string]string{
			"api/mcp.ts":      "// mcp-guard:ignore-file MCPG018 -- public data\n" + handler("", ""),
			"api/_lib/mcp.ts": dispatch}, 0},
		{"dispatcher that nothing serves over HTTP", map[string]string{
			"src/index.ts": "import { dispatch } from \"./mcp.js\";\nprocess.stdin.on(\"data\", (l) => dispatch(String(l)));\n",
			"src/mcp.ts":   dispatch}, 0},
		{"python package", map[string]string{
			"app/main.py": "from fastapi import FastAPI\nfrom .rpc import handle\n\napp = FastAPI()\n\n\n@app.post(\"/mcp\")\ndef mcp(body: dict):\n    return handle(body)\n",
			"app/rpc.py":  "def handle(body):\n    if body[\"method\"] == \"tools/list\":\n        return {\"tools\": [{\"name\": \"a\", \"inputSchema\": {}}]}\n    if body[\"method\"] == \"tools/call\":\n        return {}\n"}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range tt.files {
				p := filepath.Join(dir, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			res, err := Scan(Options{Root: dir, Rules: rules.Builtin()})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, fd := range res.Findings {
				if fd.RuleID == "MCPG018" {
					got = append(got, fd.File)
				}
			}
			if len(got) != tt.want {
				t.Fatalf("got %d MCPG018 findings %v, want %d", len(got), got, tt.want)
			}
		})
	}
}
