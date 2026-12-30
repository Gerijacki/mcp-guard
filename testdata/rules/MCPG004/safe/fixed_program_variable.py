import shutil
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("pdf")


@mcp.tool()
def extract_notes(pdf_path: str) -> str:
    converter = shutil.which("pdfannots")
    cmd = [converter, pdf_path, "-n", "annotation"]
    return subprocess.run(cmd, capture_output=True, text=True).stdout
