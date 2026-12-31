// A proxy that looks at tool calls on their way to another server: it serves no tool itself.
import express from "express";

const app = express();
app.post("/mcp", (req, res) => {
  if (req.body.method === "tools/call") console.log("call", req.body.params.name);
  forward(req, res);
});
app.listen(3000, "127.0.0.1");
