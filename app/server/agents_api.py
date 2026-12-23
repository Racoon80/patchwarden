"""Web side of the agents: the three calls an agent makes, and the installer an admin downloads."""
import asyncio
import json
import os
import shlex

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

import agents
import patchwarden as pw

from . import auth, db, mobile

router = APIRouter()
admin = auth.need("admin")
_poll = {}      # agent -> its open poll
_uploads = set()   # agents that are sending a result right now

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


INSTALLER_WIN = r'''# Patchwarden agent for the Windows computer %(name)s
#   install or renew: right-click PowerShell, "Run as administrator", then
#       powershell -ExecutionPolicy Bypass -File .\%(file)s
#   remove:
#       powershell -ExecutionPolicy Bypass -File .\%(file)s uninstall
# This file contains the agent's password: delete it after installing.
param([string]$Mode = "install")
$ErrorActionPreference = "Stop"
$Dir = Join-Path $env:ProgramData "Patchwarden"
$Task = "Patchwarden Agent"
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Host "Please run this as administrator."; exit 1 }
if ($PSVersionTable.PSVersion.Major -lt 5) { Write-Host "Windows PowerShell 5.1 is needed."; exit 1 }
Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like "*Patchwarden\agent.ps1*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
if ($Mode -eq "uninstall") {
    Remove-Item (Join-Path $Dir "agent.json"), (Join-Path $Dir "agent.ps1") -Force -ErrorAction SilentlyContinue
    Write-Host "Agent removed. Its log is still in $Dir."
    exit 0
}
New-Item -ItemType Directory -Path $Dir -Force | Out-Null
# only SYSTEM and administrators may read the folder: agent.json holds the agent's password
& icacls.exe $Dir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
$utf8 = New-Object Text.UTF8Encoding($true)
[IO.File]::WriteAllText((Join-Path $Dir "agent.json"), '%(conf)s', $utf8)
[IO.File]::WriteAllText((Join-Path $Dir "agent.ps1"), @'
%(agent)s
'@, $utf8)
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Dir\agent.ps1`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $Task -Action $action -Trigger $trigger -Principal $principal -Settings $settings | Out-Null
Start-ScheduledTask -TaskName $Task
Start-Sleep -Seconds 8
Get-Content (Join-Path $Dir "agent.log") -Tail 3 -ErrorAction SilentlyContinue
Write-Host "Installed. Patchwarden shows the computer as connected within a minute. Now delete this file."
'''


INSTALLER_LINUX = r"""#!/bin/sh
# Patchwarden agent for the Linux host %(name)s
#   install or renew:  sudo sh %(file)s
#   remove:            sudo sh %(file)s uninstall
# Debian, Ubuntu, Fedora, RHEL, Rocky, Alma, SUSE, Alpine; systemd or OpenRC. Needs Python 3 (installed if missing).
# This file contains the agent's password: delete it after installing.
set -eu
LIB=/usr/local/lib/patchwarden-agent
ETC=/etc/patchwarden-agent
STATE=/var/lib/patchwarden-agent
[ "$(id -u)" = 0 ] || { echo "Please run this as root (sudo)."; exit 1; }
if [ -d /run/systemd/system ]; then INIT=systemd
elif command -v openrc-run >/dev/null 2>&1; then INIT=openrc
else echo "Neither systemd nor OpenRC found."; exit 1; fi
stop_agent() {
  if [ $INIT = systemd ]; then systemctl disable --now patchwarden-agent >/dev/null 2>&1 || true
  else rc-service patchwarden-agent stop >/dev/null 2>&1 || true; rc-update del patchwarden-agent default >/dev/null 2>&1 || true; fi
}
if [ "${1:-}" = uninstall ]; then
  stop_agent
  rm -f /etc/systemd/system/patchwarden-agent.service /etc/init.d/patchwarden-agent
  if [ $INIT = systemd ]; then systemctl daemon-reload; fi
  rm -rf "$LIB" "$ETC"
  echo "Agent removed. Its log and backups of /etc are still in $STATE."
  exit 0
fi
PY=""
for p in python3 /usr/libexec/platform-python; do
  if command -v $p >/dev/null 2>&1 && $p -c 'import sys, ssl, json, gzip, urllib.request; sys.exit(sys.version_info < (3, 6))' 2>/dev/null; then
    PY=$(command -v $p); break
  fi
done
if [ -z "$PY" ]; then
  echo "Installing Python 3 ..."
  if command -v apt-get >/dev/null 2>&1; then apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 ca-certificates
  elif command -v dnf >/dev/null 2>&1; then dnf -y -q install python3
  elif command -v yum >/dev/null 2>&1; then yum -y -q install python3
  elif command -v zypper >/dev/null 2>&1; then zypper -n -q install python3
  elif command -v apk >/dev/null 2>&1; then apk add -q python3 ca-certificates
  else echo "No package manager found to install Python 3."; exit 1; fi
  PY=$(command -v python3)
fi
stop_agent
mkdir -p "$LIB" "$ETC" "$STATE"
chmod 755 "$LIB"; chmod 700 "$ETC" "$STATE"
(umask 077; printf '%%s\n' %(conf)s > "$ETC/agent.json")
cat > "$LIB/agent.py" <<'PATCHWARDEN_AGENT_EOF'
%(agent)s
PATCHWARDEN_AGENT_EOF
chmod 644 "$LIB/agent.py"
if [ $INIT = systemd ]; then
  cat > /etc/systemd/system/patchwarden-agent.service <<UNIT_EOF
[Unit]
Description=Patchwarden agent
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=$PY $LIB/agent.py
Restart=always
RestartSec=60
# a running apt, dnf or zypper must never be killed together with the agent
KillMode=process

[Install]
WantedBy=multi-user.target
UNIT_EOF
  systemctl daemon-reload
  systemctl enable --now patchwarden-agent >/dev/null 2>&1
else
  cat > /etc/init.d/patchwarden-agent <<INIT_EOF
#!/sbin/openrc-run
description="Patchwarden agent"
command="$PY"
command_args="$LIB/agent.py"
supervisor=supervise-daemon
respawn_delay=60
respawn_max=0
depend() { need net; }
INIT_EOF
  chmod 755 /etc/init.d/patchwarden-agent
  rc-update add patchwarden-agent default >/dev/null
  rc-service patchwarden-agent start >/dev/null
fi
sleep 5
tail -n 3 "$STATE/agent.log" 2>/dev/null || true
echo "Installed. Patchwarden shows the host as connected within a minute. Now delete this file."
"""


def _agent(request):
    h = request.headers.get("authorization", "")
    n = agents.by_token(h[7:].strip()) if h.startswith("Bearer ") else None
    if not n:
        raise HTTPException(401, {"error": "login"})
    return n


def _adopt(name):
    """First contact: from now on this host is served by its agent."""
    os_ = agents.os_of(name)
    if os_ in ("windows", "linux"):
        with pw.DB:
            have = [dict(w) for w in pw.conf().get(os_) or []]
            if any(w["name"] == name for w in have):
                return
            over = pw.jload(pw.CONFIG_FILE, {})
            over[os_] = have + [{"name": name}]
            pw.jsave(pw.CONFIG_FILE, over)
        db.audit("agent:" + name, None, "agent.first", {"os": os_})
        return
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
    # one open poll per agent (a new one ends the old), and it waits without holding a thread
    mine = _poll[name] = object()
    for _ in range(50):
        if _poll.get(name) is not mine or await request.is_disconnected():
            break
        job = agents.next_job(name)
        if job:
            return {"job": job[0], "sig": job[1]}
        await asyncio.sleep(0.5)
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
    most = agents.expects(name, jid)
    if not most:   # before a single byte is read
        return JSONResponse({"error": "gone"}, 410)
    if name in _uploads:
        return JSONResponse({"error": "busy"}, 429)
    _uploads.add(name)
    try:
        parts, size = [], 0
        async for p in request.stream():
            size += len(p)
            if size > most[0]:
                return JSONResponse({"error": "too big"}, 413)
            parts.append(p)
        body = await asyncio.to_thread(agents.unpack, b"".join(parts), most[1])
    except (ValueError, OSError, EOFError):
        raise HTTPException(400, {"error": "Ongëlteg Ufro."})
    finally:
        _uploads.discard(name)
    await asyncio.to_thread(agents.alive, name)
    if not await asyncio.to_thread(agents.answer, name, jid, body):
        return JSONResponse({"error": "gone"}, 410)
    return {"ok": True}


def _forget(name):
    """A Windows computer or a Linux host with an agent exists for Patchwarden only through it."""
    with pw.DB:
        over = pw.jload(pw.CONFIG_FILE, {})
        hit = False
        for os_ in ("windows", "linux"):
            if any(w.get("name") == name for w in over.get(os_) or []):
                over[os_] = [w for w in over[os_] if w.get("name") != name]
                hit = True
        if hit:
            pw.jsave(pw.CONFIG_FILE, over)


# ---------------------------------------------------------------- Settings page

@router.get("/api/settings/agents")
async def listing(u=Depends(admin)):
    return {"server": mobile.public_url() or None, "agents": await asyncio.to_thread(agents.listing)}


@router.post("/api/settings/agents")
async def installer(request: Request, u=Depends(admin)):
    """Makes the agent (or renews its token) and returns the file to run on the host. Shown once."""
    b = await mobile._body(request)
    name = str(b.get("name") or "").strip()
    os_ = str(b.get("os") or "unraid")
    if os_ not in agents.OSES:
        raise HTTPException(400, {"error": "Ongëlteg Ufro."})
    url = mobile.public_url()
    if not url:
        raise HTTPException(409, {"error": "Fir Agenten muss d'Adress vu baussen (app.public_url) agestallt sinn."})
    if not agents.NAME.fullmatch(name):
        raise HTTPException(400, {"error": "Numm vum Host: Buschtawen, Zifferen, Punkt a Strécher."})
    if any(x["name"] == name and x.get("docker") == "local" for x in pw.conf().get("unraid") or []):
        raise HTTPException(409, {"error": "Op dësem Host leeft de Patchwarden selwer, do brauch et keen Agent."})
    known = {a["name"]: a["os"] for a in await asyncio.to_thread(agents.listing)}
    if name in known and known[name] != os_:
        raise HTTPException(409, {"error": "Deen Numm huet schonn en Agent fir en anere System."})
    tok = await asyncio.to_thread(agents.create, name, os_)
    db.audit(u["username"], auth.client_ip(request), "agent.new", {"name": name, "os": os_})
    if os_ == "windows":
        key = await asyncio.to_thread(agents.public_key_ec)
        conf = json.dumps({"server": url, "name": name, "token": tok, "key": key})
        with open(os.path.join(os.path.dirname(agents.__file__), "windows", "agent.ps1"), encoding="utf-8") as f:
            agent = f.read().strip()
        if "\n'@" in "\n" + agent:
            raise HTTPException(500, {"error": "agent.ps1"})
        f = f"patchwarden-agent-{name}.ps1"
        return {"file": f, "script": INSTALLER_WIN % {"name": name, "file": f, "conf": conf.replace("'", "''"),
                                                      "agent": agent}}
    if os_ == "linux":
        conf = json.dumps({"server": url, "name": name, "token": tok, "key": await asyncio.to_thread(agents.public_key_ec)})
        with open(os.path.join(os.path.dirname(agents.__file__), "linux", "agent.py"), encoding="utf-8") as f:
            agent = f.read().strip()
        if "\nPATCHWARDEN_AGENT_EOF" in "\n" + agent:
            raise HTTPException(500, {"error": "agent.py"})
        f = f"patchwarden-agent-{name}.sh"
        return {"file": f, "script": INSTALLER_LINUX % {"name": name, "file": f, "conf": shlex.quote(conf), "agent": agent}}
    conf = json.dumps({"server": url, "name": name, "token": tok, "key": await asyncio.to_thread(agents.public_key)})
    f = f"patchwarden-agent-{name}.sh"
    return {"file": f, "script": INSTALLER % {"name": name, "file": f, "conf": shlex.quote(conf)}}


@router.delete("/api/settings/agents/{name}")
async def remove(request: Request, name: str, u=Depends(admin)):
    if await asyncio.to_thread(agents.delete, name):
        await asyncio.to_thread(_forget, name)
        db.audit(u["username"], auth.client_ip(request), "agent.delete", {"name": name})
    return {"ok": True}
