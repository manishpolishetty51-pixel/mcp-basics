"""Restaurant MCP server.

Run over stdio (default, what MCP clients launch):  python mcp_server.py
Run over HTTP for remote agents:                    python mcp_server.py --http [--port 8080]

Over HTTP, every sign-in needs a 4-digit code that is printed in this terminal (see auth.py).
Set MCP_PUBLIC_URL to the address people connect to if it is not http://127.0.0.1:8080.

Each function marked @mcp.tool() is published to clients. Its name, docstring and
type hints tell a model what the tool does and which arguments it takes.

stdio uses stdout for the protocol, so nothing in this process may print to it.
"""

import argparse

from mcp.server.mcpserver import MCPServer

import auth
from data import DATES, RESTAURANTS

provider = auth.OwnerCodeProvider()
mcp = MCPServer("restaurant", auth_server_provider=provider, auth=auth.auth_settings())
auth.add_login_route(mcp, provider)


@mcp.tool()
def search_restaurants_by_cuisine(cuisine_type: str) -> list[dict]:
    """List restaurants for a cuisine: Indian, Italian, Chinese or Mexican."""
    wanted = cuisine_type.strip().lower()
    return [
        {"name": name, "rating": r["rating"], "price": r["price"]}
        for name, r in RESTAURANTS.items()
        if r["cuisine"].lower() == wanted
    ]


@mcp.tool()
def get_specialities(query: str = "") -> list[dict]:
    """Signature dishes and who serves them. `query` is a cuisine, part of a dish name, or empty for all."""
    wanted = query.strip().lower()
    return [
        {"dish": dish, "restaurant": name, "cuisine": r["cuisine"], "rating": r["rating"]}
        for name, r in RESTAURANTS.items()
        for dish in r["dishes"]
        if wanted in dish.lower() or wanted == r["cuisine"].lower()
    ]


@mcp.tool()
def check_reservation_availability(restaurant_name: str, date: str, party_size: int) -> str:
    """Check whether a restaurant has a table on a date (YYYY-MM-DD) for a party size."""
    wanted = restaurant_name.strip().lower()
    name = next((n for n in RESTAURANTS if n.lower() == wanted), None)
    if name is None:
        return f"Restaurant '{restaurant_name}' not found."
    if date not in DATES:
        return f"No availability data for {date}. Data covers only {', '.join(DATES)}."
    if date in RESTAURANTS[name]["free_on"]:
        return f"✓ {name} has availability for {party_size} people on {date}"
    return f"✗ {name} is fully booked for {date}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Restaurant MCP server")
    parser.add_argument("--http", action="store_true", help="serve over streamable HTTP instead of stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()

    if args.http:
        mcp.run(
            "streamable-http", host=args.host, port=args.port, transport_security=auth.transport_security()
        )
    else:
        mcp.run()  # stdio transport


if __name__ == "__main__":
    main()
