#!/usr/bin/env python3
"""ZAHER edition: puts apps, files and launcher versions, encrypted, into a repository's zaher/ folder.

    python tools/zaher_publish.py newkey zaher.key --repo owner/name       a new key file (once; keep it private)
    python tools/zaher_publish.py --key zaher.key --out <repo> COMMAND ...
        init                                       an empty list, the switch closed
        app my.papp --id zaher.my --name "My app" --version 1.0.0 --description "One line" [--icon icon.png]
                                                   add or replace an app: it shows in the Store, ZAHER Apps
        file guide.pdf --path docs/guide.pdf       any other file: /sd/ZAHER/docs/guide.pdf
        launcher launcher_x.bin --board guition_p4_7_v3       the app image (not the _full one)
        icon folder.png                            the ZAHER folder's icon
        remove ID_OR_PATH                          no longer offered (boards keep what they have)
        list                                       what is published
        switch open|closed                         the same as editing zaher/SWITCH.txt on GitHub
Then commit and push <repo>. The key file must never be committed. Needs: pip install cryptography."""
import argparse, hashlib, json, os, re, secrets, struct, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SWITCH = ("{0}\n\n"
          "The first word is the switch: open = boards with the ZAHER key get updates, closed = they get nothing.\n"
          "Edit this file on GitHub, change the first word, and commit. Boards see it after about 5 minutes.\n")


def read_key(path):
    t = open(path, encoding="utf-8-sig").read()
    k = re.search(r"^key=([0-9a-fA-F]{64})\s*$", t, re.M)
    if not k:
        sys.exit(f"{path}: no key in it")
    return bytes.fromhex(k.group(1))


def seal(key, data):
    nonce = secrets.token_bytes(12)
    return b"ZHR1" + nonce + AESGCM(key).encrypt(nonce, data, None)


def unseal(key, blob):
    assert blob[:4] == b"ZHR1", "not a ZAHER file"
    return AESGCM(key).decrypt(blob[4:16], blob[16:], None)


class Repo:
    def __init__(self, out, key):
        self.dir, self.key = os.path.join(out, "zaher"), key
        self.cat_path = os.path.join(self.dir, "catalogue.zhr")
        self.cat = {"format": 1, "apps": [], "files": [], "launcher": {}}
        if os.path.exists(self.cat_path):
            self.cat = json.loads(unseal(key, open(self.cat_path, "rb").read()))

    def put(self, data):
        """An encrypted copy under a name that says nothing; {"src","sha256","size"} for the list"""
        sha = hashlib.sha256(data).hexdigest()
        for e in self.entries():                        # published already: no second copy
            if e["sha256"] == sha:
                return {k: e[k] for k in ("src", "sha256", "size")}
        src = f"files/{secrets.token_hex(12)}.zhr"
        os.makedirs(os.path.join(self.dir, "files"), exist_ok=True)
        open(os.path.join(self.dir, src), "wb").write(seal(self.key, data))
        return {"src": src, "sha256": sha, "size": len(data)}

    def entries(self):
        c = self.cat
        out = c["apps"] + [a["icon"] for a in c["apps"] if a.get("icon")] + c["files"] + list(c["launcher"].values())
        return out + ([c["folder_icon"]] if c.get("folder_icon") else [])

    def save(self):
        os.makedirs(os.path.join(self.dir, "files"), exist_ok=True)
        open(self.cat_path, "wb").write(seal(self.key, json.dumps(self.cat, ensure_ascii=False).encode()))
        used = {os.path.basename(e["src"]) for e in self.entries()}
        for f in os.listdir(os.path.join(self.dir, "files")):
            if f.endswith(".zhr") and f not in used:
                os.remove(os.path.join(self.dir, "files", f))

    def switch(self, word):
        os.makedirs(self.dir, exist_ok=True)
        open(os.path.join(self.dir, "SWITCH.txt"), "w", newline="\n").write(SWITCH.format(word))


def image_info(data):
    """(version, project) of an ESP32-P4 app image"""
    if data[0] != 0xE9 or struct.unpack_from("<I", data, 32)[0] != 0xABCD5432:
        sys.exit("not an app image (use launcher_<board>.bin or update_*.bin, not the _full one)")
    s = lambda o: data[o:o + 32].split(b"\0")[0].decode()
    return s(32 + 16), s(32 + 48)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "newkey":
        p = argparse.ArgumentParser(); p.add_argument("cmd"); p.add_argument("file"); p.add_argument("--repo", required=True)
        a = p.parse_args()
        if os.path.exists(a.file):
            sys.exit(f"{a.file} exists: a new key would lock out every card that has the old one")
        open(a.file, "w", newline="\r\n").write(
            f"# ZAHER Launcher: private updates. Keep this file at ZAHER/zaher.key on the SD card.\n"
            f"# Whoever has this file gets the updates: do not publish it.\nrepo={a.repo}\nkey={secrets.token_hex(32)}\n")
        return print("made", a.file)
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--key", required=True); p.add_argument("--out", required=True)
    s = p.add_subparsers(dest="cmd", required=True)
    s.add_parser("init"); s.add_parser("list")
    q = s.add_parser("app"); q.add_argument("papp"); q.add_argument("--id", required=True); q.add_argument("--name", required=True)
    q.add_argument("--version", required=True); q.add_argument("--icon")
    q.add_argument("--description", help="one line in English for the Store, at most 120 characters")
    q = s.add_parser("file"); q.add_argument("src"); q.add_argument("--path", required=True)
    q = s.add_parser("launcher"); q.add_argument("bin"); q.add_argument("--board", required=True)
    q = s.add_parser("icon"); q.add_argument("png")
    q = s.add_parser("remove"); q.add_argument("what")
    q = s.add_parser("switch"); q.add_argument("word", choices=["open", "closed"])
    a = p.parse_args()
    r = Repo(a.out, read_key(a.key)); c = r.cat
    rd = lambda f: open(f, "rb").read()
    if a.cmd == "init":
        r.save()
        if not os.path.exists(os.path.join(r.dir, "SWITCH.txt")): r.switch("closed")
    elif a.cmd == "switch":
        return r.switch(a.word)
    elif a.cmd == "app":
        name = re.sub(r"[^a-z0-9_]", "_", a.id.split(".")[-1].lower())
        if rd(a.papp)[:4] != b"PAP2": sys.exit(f"{a.papp}: not a .papp")
        e = {"id": a.id, "name": a.name, "version": a.version, "dir": name, "file": name + ".papp", **r.put(rd(a.papp))}
        if a.icon: e["icon"] = r.put(rd(a.icon))
        old = next((x for x in c["apps"] if x["id"] == a.id), {})
        text = a.description or old.get("description", "")
        if len(text) > 120 or not text.isascii(): sys.exit("description: plain English letters, at most 120")
        if text: e["description"] = text
        if any(x["dir"] == name and x["id"] != a.id for x in c["apps"]): sys.exit(f"another app uses the folder {name}")
        c["apps"] = [x for x in c["apps"] if x["id"] != a.id] + [e]
    elif a.cmd == "file":
        if a.path.startswith(("/", ".")) or ".." in a.path or re.search(r'[\\:*?"<>|]', a.path): sys.exit("bad path")
        c["files"] = [x for x in c["files"] if x["path"] != a.path] + [{"path": a.path, **r.put(rd(a.src))}]
    elif a.cmd == "launcher":
        ver, proj = image_info(rd(a.bin))
        if proj != ("launcher" if a.board == "guition_p4_43" else f"launcher_{a.board}"): sys.exit(f"{a.bin} is for {proj}")
        c["launcher"][a.board] = {"version": ver, **r.put(rd(a.bin))}
    elif a.cmd == "icon":
        c["folder_icon"] = r.put(rd(a.png))
    elif a.cmd == "remove":
        n = len(c["apps"]) + len(c["files"])
        c["apps"] = [x for x in c["apps"] if x["id"] != a.what]; c["files"] = [x for x in c["files"] if x["path"] != a.what]
        if n == len(c["apps"]) + len(c["files"]): sys.exit("nothing by that name")
    for x in c["apps"]: print(f"app       {x['id']}  {x['name']}  {x['version']}")
    for x in c["files"]: print(f"file      {x['path']}")
    for b, x in c["launcher"].items(): print(f"launcher  {b}  {x['version']}")
    if a.cmd != "list": r.save()


main()
