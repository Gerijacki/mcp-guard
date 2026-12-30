from pathlib import Path

from mcp.server import Server


class Registry:
    def __init__(self):
        self._tools = {
            "read_note": ToolMetadata(
                name="read_note",
                description="Read a note.",
                input_schema={"type": "object"},
                handler=self.load_note,
            ),
        }

    async def load_note(self, filename: str) -> str:
        root = Path("/srv/notes").resolve()
        target = (root / filename).resolve()
        if not target.is_relative_to(root):
            raise ValueError("outside the notes folder")
        return target.read_text()
