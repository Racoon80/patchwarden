"""How much a caller may send. Counted while it arrives: a Content-Length header can be missing or wrong."""
from starlette.exceptions import HTTPException

# before sign-in nobody has a reason to send more than a few hundred bytes
SMALL = {"/api/app/token", "/api/auth/login", "/api/agent/poll", "/api/agent/step"}


def limit(path):
    if path in SMALL:
        return 16 * 2**10
    if path.startswith("/api/agent/result/"):
        return 20 * 2**20   # gzipped; agents_api checks first whether anybody waits for it
    return 2**20


class BodyLimit:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        most, size = limit(scope["path"]), 0

        async def counted():
            nonlocal size
            m = await receive()
            size += len(m.get("body") or b"")
            if size > most:
                raise HTTPException(413, {"error": "Ze grouss."})
            return m
        await self.app(scope, counted, send)
