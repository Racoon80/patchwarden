"""The short Patchwarden chat message (a long list of numbered items with CVE numbers is unreadable in a chat).

Five packs with FIXED numbers, so "patch jo 1" always means the same kind of thing:
  1 urgent apps   2 other apps   3 rented servers (VPS)   4 Proxmox + LXC/VM   5 Unraid
Containers of one compose project are one app and are decided together. What the night run would refuse is not offered,
it is listed as "by hand". Packs and "alles" only cover what was shown last (state "shown"), never items that a
later scan added. Details (versions, CVEs) only on request: "patch 1" or "patch plex".
"""
import os

import patchwarden as pw

PACKS = {1: "🔴 *Dringend*", 2: "🟠 *Aner Appen*", 3: "🌍 *VPS*", 4: "🖥️ *Proxmox*", 5: "💾 *Unraid*"}
NOTE = {3: "Neistart wann néideg", 4: "mat Neistart, ee Server pro Nuecht", 5: "mat Neistart"}
ALL = ("alles", "all", "allen")


_inv = {"mtime": None, "proj": {}, "skipped": []}


def inventory():
    """Compose projects and skipped targets. The file is 65 MB: only read again when it changed."""
    try:
        m = os.stat(os.path.join(pw.DATA, "inventory.json")).st_mtime_ns
    except OSError:
        return _inv
    if m != _inv["mtime"]:
        j = pw.jload("inventory.json", {})
        _inv.update(mtime=m, skipped=j.get("skipped", []),
                    proj={t["id"]: t.get("compose_project") for t in j.get("targets", [])})
    return _inv


def apps(items):
    """Open items -> apps: {label, pack, items, manual}. One compose project on one host is one app."""
    proj = inventory()["proj"]
    groups = {}
    for i in items:
        p = proj.get(i["target"]) if i["kind"] == "docker" else None
        # a part that cannot be done at night must not hide the rest of its app
        key = (i["host"], p, bool(i.get("manual"))) if p else (i["target"], i.get("action") == "reboot")
        groups.setdefault(key, []).append(i)
    out = []
    for its in groups.values():
        names = sorted((i["name"] for i in its), key=lambda n: (len(n), n.lower()))
        label = names[0]
        if len(names) > 1:
            pre = os.path.commonprefix([n.lower() for n in names])
            if pre != names[0].lower():  # cut at a separator: app-c(hrome|dp) -> app
                pre = pre[:max(pre.rfind("-"), pre.rfind("_"), 0)]
            if len(pre) >= 3:
                label = names[0][:len(pre)]
        if its[0]["kind"] == "docker":
            pack = 1 if max(i["level"] for i in its) >= 4 else 2
            if its[0]["host"] != pw.scan_host():
                label += f" ({its[0]['host']})"
        else:
            pack = {"vps": 3, "unraid": 5}.get(its[0]["kind"], 4)
            if pack == 5:
                label = its[0]["host"]
        if its[0].get("action") == "reboot":
            label += " (Neistart)"
        out.append({"label": label, "pack": pack, "items": its, "manual": its[0].get("manual")})
    return sorted(out, key=lambda a: a["label"].lower())


def _open(db):
    return [i for i in db["items"].values() if i["status"] == "open"]


def overview(mark=True, only_new=False):
    with pw.DB:
        return _overview(mark, only_new)


def _overview(mark, only_new):
    """The message. only_new (07:30 cron): empty when there is nothing new and no night result."""
    import night as nt
    db = pw.jload("items.json", {"items": {}, "next": 1})
    st = pw.jload("state.json", {})
    open_ = _open(db)
    new = [i for i in open_ if not i.get("reported")]
    ln = st.get("last_night") or {}
    ntext = nt.night_text(ln) if only_new and not ln.get("reported") else ""
    if only_new and not new and not ntext:
        return ""
    al = apps(open_)
    blocks = [ntext] if ntext else []
    offered = [a for a in al if not a["manual"]]
    blocks.append("🛡️ *Patchwarden*" + ("" if offered else "\nNäischt ze entscheeden. ✅"))
    for n, title in PACKS.items():
        pack = [a for a in offered if a["pack"] == n]
        if pack:
            note = f" – {NOTE[n]}" if n in NOTE else ""
            blocks.append(f"*{n}* · {title} ({len(pack)}){note}\n" + ", ".join(a["label"] for a in pack))
    manual = [a for a in al if a["manual"]]
    if manual:
        blocks.append(f"✋ *Geet net automatesch* ({len(manual)})\n" + ", ".join(a["label"] for a in manual))
    queued = [i for i in db["items"].values() if i["status"] == "queued"]
    if queued:
        blocks.append(f"⏳ *Fir d'Nuecht accordéiert* ({len(apps(queued))})\n"
                      + ", ".join(a["label"] for a in apps(queued))
                      + "".join(f"\n   ✋ {i['name']}: {i['night_note']}" for i in queued if i.get("night_note")))
    if offered:
        top = min(offered, key=lambda a: a["pack"])
        first = top["pack"]
        blocks.append(f"*patch jo {first}* → maachen, d'Nuecht mat Backup\n*patch nee {first}* → net maachen\n"
                      f"*patch {first}* → Detailer\nEng App eleng: *patch jo {top['label']}*"
                      + (f"\n🌐 {pw.conf()['web_url']}" if pw.conf().get("web_url") else ""))
    if mark:
        for i in new:
            i["reported"] = True
        pw.jsave("items.json", db)
        st = pw.jload("state.json", {})
        st["shown"] = [i["id"] for i in open_]
        if ntext:
            st.setdefault("last_night", {})["reported"] = True
        pw.jsave("state.json", st)
    return "\n\n".join(blocks)


def find(al, word):
    """Apps for one word: pack number, app label or container name; else a unique part of a name."""
    w = word.lower()
    if w.isdigit():
        return [a for a in al if a["pack"] == int(w) and not a["manual"]]
    names = [(a, {a["label"].lower()} | {i["name"].lower() for i in a["items"]}) for a in al]
    exact = [a for a, ns in names if w in ns]
    return exact or [a for a, ns in names if any(w in n for n in ns)]


def _line(a):
    its = a["items"]
    if its[0]["kind"] == "docker":
        what = "neit Image" + (f" fir {len(its)} Container" if len(its) > 1 else "")
    else:
        what = its[0]["what"]
    crit, high = max(i.get("n_crit", 0) for i in its), max(i.get("n_high", 0) for i in its)
    kev = sorted({c for i in its for c in i.get("kev", [])})
    why = "Lück gëtt schonn ausgenotzt" if kev else f"{crit} kritesch Lück{'en' if crit > 1 else ''}" if crit else \
        f"{high} héich Lück{'en' if high > 1 else ''}" if high else "keng wichteg Lück"
    return f"• *{a['label']}*: {what}, {why}" + (f"\n   ✋ {a['manual']}" if a["manual"] else "")


def detail(word):
    al = apps(_open(pw.jload("items.json", {"items": {}})))
    hit = find(al, word)
    if not hit:
        return f"Näischt op fir „{word}\"."
    if word.isdigit() or len(hit) > 1:
        head = PACKS[int(word)] if word.isdigit() else f"🔎 *{word}*"
        return head + "\n" + "\n".join(_line(a) for a in hit)
    lines = [_line(hit[0])]
    for i in hit[0]["items"]:
        cves = ", ".join(v["cve"] + (f" ({v['score']:.1f})" if v.get("score") else "") for v in i.get("top", []))
        lines.append(f"   {i['name']}: {i['what']}" + (f"\n   {cves}" if cves else ""))
    return "\n".join(lines)


def decide(approve=None, reject=None, without=None):
    with pw.DB:
        return _decide(approve, reject, without)


def _decide(approve, reject, without):
    """Words = pack numbers, names or "alles". Anything unclear changes nothing at all."""
    db = pw.jload("items.json", {"items": {}, "next": 1})
    shown = pw.jload("state.json", {}).get("shown")
    al = apps(_open(db))
    problems, picked, late = [], {}, set()

    def pick(words):
        got = []
        for w in map(str, words or []):
            many = w.isdigit() or w.lower() in ALL
            if many and shown is None:
                problems.append("Kuck fir d'éischt *patch lëscht*, d'Nummere sinn nei.")
                continue
            hit = [a for a in al if not a["manual"]] if w.lower() in ALL else find(al, w)
            if not hit:
                problems.append(f"„{w}\" ass net op.")
            elif not many and len(hit) > 1 and len({a["label"] for a in hit}) > 1:
                problems.append(f"„{w}\" ass net kloer: " + ", ".join(a["label"] for a in hit) + "?")
            for a in hit:
                if many:
                    late.update(i["name"] for i in a["items"] if i["id"] not in shown)
                    a = {**a, "items": [i for i in a["items"] if i["id"] in shown]}
                if a["items"]:
                    got.append(a)
        return got

    skip = {i["id"] for a in pick(without) for i in a["items"]}
    picked["queued"], picked["rejected"] = pick(approve), pick(reject)
    ids = {k: {i["id"] for a in v for i in a["items"]} - skip for k, v in picked.items()}
    if ids["queued"] & ids["rejected"]:
        problems.append("Déiselwecht App steet bei jo a bei nee.")
    if problems:
        return "❓ " + "\n".join(dict.fromkeys(problems)) + "\nNäischt geännert."
    out = []
    for status, text in (("queued", "✅ Gëtt d'Nuecht gemaach: "), ("rejected", "❌ Gëtt net gemaach: ")):
        done, hand = [], []
        for a in picked[status]:
            its = [i for i in a["items"] if i["id"] in ids[status]]
            if not its or a["label"] in done:
                continue
            if status == "queued" and a["manual"]:
                hand.append(f"✋ {a['label']}: {a['manual']}")
                continue
            for i in its:
                db["items"][i["id"]].update(status=status, decided=pw.now())
            done.append(a["label"])
        if done:
            out.append(text + ", ".join(done))
        out += hand
    if late:
        out.append("ℹ️ Nei zënter der leschter Lëscht, net matgeholl: " + ", ".join(sorted(late)))
    pw.jsave("items.json", db)
    if ids["queued"] and not pw.conf().get("night_run_enabled"):
        out.append("ℹ️ Den Nuetslaf ass ausgeschalt, d'Schlaang waart.")
    return "\n".join(out) or "Näischt geännert."
