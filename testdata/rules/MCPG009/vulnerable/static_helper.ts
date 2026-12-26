import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";

class Converter {
  static async convert({ filePath, url }: { filePath?: string; url?: string }): Promise<{ text: string }> {
    const response = await fetch(url);
    return { text: await response.text() };
  }
}

const server = new Server({ name: "convert", version: "1.0.0" }, { capabilities: { tools: {} } });

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const validatedArgs = Schema.parse(request.params.arguments);
  return await Converter.convert({ url: validatedArgs.url });
});
