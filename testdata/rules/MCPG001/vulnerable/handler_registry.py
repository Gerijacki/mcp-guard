from mcp.server import Server


class Registry:
    def __init__(self, root):
        self.root = root
        self._tools = {
            "read_note": ToolMetadata(
                name="read_note",
                description="Read a note.",
                input_schema={"type": "object"},
                handler=self.load_note,
            ),
        }

    async def load_note(self, filename: str) -> str:
        with open(self.root / filename) as handle:
            return handle.read()
