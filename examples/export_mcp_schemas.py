"""Print the owner MCP tool schemas from the running tool registry."""

import asyncio
import inspect
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from vault_zeta.mcp_server import create_server


async def main():
    with TemporaryDirectory() as directory:
        server = create_server(str(Path(directory) / "schema.db"))
        tools = sorted(await server.list_tools(), key=lambda tool: tool.name)
        schemas = [tool.model_dump(mode="json", by_alias=True, exclude_none=True) for tool in tools]
        # Python 3.13 strips docstring indentation at compile time. Match it on older runtimes.
        for schema in schemas:
            if "description" in schema:
                schema["description"] = inspect.cleandoc(schema["description"])
        print(json.dumps(schemas, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
