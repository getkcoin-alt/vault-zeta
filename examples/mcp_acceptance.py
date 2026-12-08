"""Write and recall a disposable memory using a real MCP transport."""

import argparse
import asyncio
import json
import os
from contextlib import asynccontextmanager
from tempfile import TemporaryDirectory
from uuid import uuid4

import httpx2
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client


@asynccontextmanager
async def connection(url, scope):
    if url:
        token = os.environ["VAULT_ZETA_AGENT_TOKEN"]
        async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=15) as http:
            async with streamable_http_client(url, http_client=http) as (reader, writer):
                yield reader, writer
    else:
        with TemporaryDirectory() as directory:
            server = StdioServerParameters(
                command="vault-zeta-mcp",
                args=["--memory-scope", scope],
                env={**os.environ, "VAULT_ZETA_DB": directory + "/vault.db"},
            )
            async with stdio_client(server) as (reader, writer):
                yield reader, writer


async def verify(url, scope):
    marker = "vzacceptance" + uuid4().hex
    async with connection(url, scope) as streams, ClientSession(*streams) as session:
        await session.initialize()
        names = {tool.name for tool in (await session.list_tools()).tools}
        assert {"memory_search", "memory_store"} <= names
        request = {
            "memory": {"content": marker, "scope": scope, "source": "disposable acceptance fixture"},
            "request_id": str(uuid4()),
        }
        response = await session.call_tool("memory_store", request)
        saved = json.loads(response.content[0].text)
        assert saved.get("ok"), saved
        repeated = await session.call_tool("memory_store", request)
        assert json.loads(repeated.content[0].text)["replayed"]
        result = await session.call_tool("memory_search", {"query": marker, "scope": scope})
        matching = json.loads(result.content[0].text)["memories"]
        assert len(matching) == 1 and matching[0]["id"] == saved["id"]
        print("PASS: MCP initialize, discover, store, retry, and recall")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="HTTPS endpoint for a disposable staging scope")
    parser.add_argument("--scope", default="staging/phase-1")
    args = parser.parse_args()
    asyncio.run(verify(args.url, args.scope))
