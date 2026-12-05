"""Serve the in-process GQLStrike lab over HTTP on loopback (demo only).

The lab is intentionally vulnerable. It binds to 127.0.0.1 only.

Usage:
    python examples/lab_server.py --policy open_node --port 4000

Lab tokens: token-alice, token-bob, token-admin.
Policies: protected, open_node, open_nested, public.
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

from gqlstrike.core.lab_schema import default_lab_state, execute_lab


def make_handler(policy: str) -> type[BaseHTTPRequestHandler]:
    state = default_lab_state(policy)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            try:
                payload = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self.send_response(400)
                self.end_headers()
                return
            auth = self.headers.get("Authorization") or None
            body = execute_lab(
                state,
                str(payload.get("query") or ""),
                variables=payload.get("variables") or None,
                authorization=auth,
            )
            raw = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *_args: object) -> None:
            return

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--policy",
        default="open_node",
        choices=["protected", "open_node", "open_nested", "public"],
    )
    parser.add_argument("--port", type=int, default=4000)
    args = parser.parse_args()
    server = HTTPServer(("127.0.0.1", args.port), make_handler(args.policy))
    print(f"Lab ({args.policy}) on http://127.0.0.1:{args.port}/graphql")
    server.serve_forever()


if __name__ == "__main__":
    main()
