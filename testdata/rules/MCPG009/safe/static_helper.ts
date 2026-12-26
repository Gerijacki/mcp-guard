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
  const target = request.params.arguments?.url;
  // A fixed URL: the model's value is only used as a file name.
  return await Converter.convert({ url: "https://example.com/convert", filePath: target });
});
