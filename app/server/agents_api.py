"""Web side of the agents: the three calls an agent makes, and the installer an admin downloads."""
import asyncio
import json
import shlex

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

import agents
import patchwarden as pw

from . import auth, db, mobile

router = APIRouter()
admin = auth.need("admin")
MAX_RESULT = 90 * 2**20

INSTALLER = r'''#!/bin/bash
# Patchwarden agent for the Unraid host %(name)s
#   install or renew:  bash %(file)s
#   remove:            bash %(file)s uninstall
# This file contains the agent's password: delete it after installing.
set -eu
DIR=/mnt/user/appdata/patchwarden-agent
IMAGE=ghcr.io/racoon80/patchwarden:latest
[ "$(id -u)" = 0 ] || { echo "Please run this as root."; exit 1; }
[ -f /etc/unraid-version ] || { echo "This is not an Unraid host."; exit 1; }
command -v docker >/dev/null || { echo "Docker is not running."; exit 1; }
if [ "${1:-}" = uninstall ]; then
  docker rm -f patchwarden-agent 2>/dev/null || true
  rm -f "$DIR/agent.json"
  echo "Agent removed. Its backups are still in $DIR/backups."
  exit 0
fi
docker pull "$IMAGE"
mkdir -p "$DIR" && chmod 700 "$DIR"
(umask 077; printf '%%s\n' %(conf)s > "$DIR/agent.json")
docker rm -f patchwarden-agent >/dev/null 2>&1 || true
docker run -d --name patchwarden-agent --restart unless-stopped --privileged --pid=host --no-healthcheck \
  --log-opt max-size=5m --log-opt max-file=2 -e TZ="$(readlink /etc/localtime | sed 's#.*/zoneinfo/##' || true)" \
  -v /var/run/docker.sock:/var/run/docker.sock -v "$DIR":/data "$IMAGE" agent >/dev/null
sleep 5
docker logs --tail 5 patchwarden-agent
echo "Installed. Patchwarden shows the host as connected within a minute. Now delete this file."
'''


def _agent(request):
    h = request.headers.get("authorization", "")
    n = agents.by_token(h[7:].strip()) if h.startswith("Bearer ") else None
    if not n:
        raise HTTPException(401, {"error": "login"})
    return n


def _adopt(name):
    """First contact: from now on this host is served by its agent."""
    with pw.DB:
        c = pw.conf()
        un = [dict(u) for u in c.get("unraid") or []]
        hit = next((u for u in un if u["name"] == name), None)
        if hit and hit.get("docker") == "local":
            return
        if hit:
            hit["docker"] = "agent"
        else:
            un.append({"name": name, "addr": "agent", "docker": "agent"})
        over = pw.jload(pw.CONFIG_FILE, {})
        over["unraid"] = un
        pw.jsave(pw.CONFIG_FILE, over)
    db.audit("agent:" + name, None, "agent.first", {"before": "ssh" if hit else None})


@router.post("/api/agent/poll")
async def poll(request: Request):
    name = await asyncio.to_thread(_agent, request)
    try:
        version = str((await request.json()).get("version") or "")[:20]
    except (ValueError, AttributeError):
        version = ""
    if await asyncio.to_thread(agents.alive, name, version):
        await asyncio.to_thread(_adopt, name)
    # short waits: a closed connection must not take a job with it for long
    for _ in range(25):
        if await request.is_disconnected():
            return JSONResponse({})
        job = await asyncio.to_thread(agents.next_job, name, 1)
        if job:
            return {"job": job[0], "sig": job[1]}
    return {}


@router.post("/api/agent/step")
async def step(request: Request):
    name = await asyncio.to_thread(_agent, request)
    b = await mobile._body(request)
    await asyncio.to_thread(agents.alive, name)
    ok = await asyncio.to_thread(agents.step, name, str(b.get("id")), str(b.get("text") or "")[:200])
    return {"ok": ok}


@router.post("/api/agent/result/{jid}")
async def result(request: Request, jid: str):
    name = await asyncio.to_thread(_agent, request)
    parts, size = [], 0
    async for p in request.stream():
        size += len(p)
        if size > MAX_RESULT:
            return JSONResponse({"error": "too big"}, 413)
        parts.append(p)
    try:
        body = await asyncio.to_thread(agents.unpack, b"".join(parts))
    except Exception:
        raise HTTPException(400, {"error": "Ongëlteg Ufro."})
    await asyncio.to_thread(agents.alive, name)
    if not await asyncio.to_thread(agents.answer, name, jid, body):
        return JSONResponse({"error": "gone"}, 410)
    return {"ok": True}


# ---------------------------------------------------------------- Settings page

@router.get("/api/settings/agents")
async def listing(u=Depends(admin)):
    return {"server": mobile.public_url() or None, "agents": await asyncio.to_thread(agents.listing)}


@router.post("/api/settings/agents")
async def installer(request: Request, u=Depends(admin)):
    """Makes the agent (or renews its token) and returns the file to run on the host. Shown once."""
    b = await mobile._body(request)
    name = str(b.get("name") or "").strip()
    url = mobile.public_url()
    if not url:
        raise HTTPException(409, {"error": "Fir Agenten muss d'Adress vu baussen (app.public_url) agestallt sinn."})
    if not agents.NAME.fullmatch(name):
        raise HTTPException(400, {"error": "Numm vum Host: Buschtawen, Zifferen, Punkt a Strécher."})
    if any(x["name"] == name and x.get("docker") == "local" for x in pw.conf().get("unraid") or []):
        raise HTTPException(409, {"error": "Op dësem Host leeft de Patchwarden selwer, do brauch et keen Agent."})
    tok = await asyncio.to_thread(agents.create, name)
    conf = json.dumps({"server": url, "name": name, "token": tok, "key": await asyncio.to_thread(agents.public_key)})
    db.audit(u["username"], auth.client_ip(request), "agent.new", {"name": name})
    f = f"patchwarden-agent-{name}.sh"
    return {"file": f, "script": INSTALLER % {"name": name, "file": f, "conf": shlex.quote(conf)}}


@router.delete("/api/settings/agents/{name}")
async def remove(request: Request, name: str, u=Depends(admin)):
    if await asyncio.to_thread(agents.delete, name):
        db.audit(u["username"], auth.client_ip(request), "agent.delete", {"name": name})
    return {"ok": True}
