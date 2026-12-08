"""Print the owner MCP tool schemas from the running tool registry."""

import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from vault_zeta.mcp_server import create_server


async def main():
    with TemporaryDirectory() as directory:
        server = create_server(str(Path(directory) / "schema.db"))
        tools = sorted(await server.list_tools(), key=lambda tool: tool.name)
        print(
            json.dumps(
                [tool.model_dump(mode="json", by_alias=True, exclude_none=True) for tool in tools], indent=2
            )
        )


if __name__ == "__main__":
    asyncio.run(main())
