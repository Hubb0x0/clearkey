"""Reconstruction .git : index (fichiers suivis) + historique (commits), zlib."""
import hashlib
import struct
import zlib

from clearkey import detect
from clearkey.sources import Blob, Ctx, gitdump


def _obj(typ, payload):
    store = f"{typ} {len(payload)}".encode() + b"\0" + payload
    return hashlib.sha1(store).hexdigest(), zlib.compress(store)


def _index(entries):                       # entries: [(name, blobsha_hex)]
    out = b"DIRC" + struct.pack(">II", 2, len(entries))
    for name, sha in entries:
        nb = name.encode()
        fixed = b"\0" * 40 + bytes.fromhex(sha) + struct.pack(">H", len(nb))
        block = fixed + nb
        total = 62 + len(nb) + 1
        block += b"\0" * (((total + 7) // 8) * 8 - len(block))
        out += block
    return out + b"\0" * 20                 # faux checksum de fin (ignoré)


class FakeGit:
    def __init__(self, routes):
        self.routes = routes                # {chemin_exact: bytes}
        self.hits = []

    def fetch(self, url, follow=True):
        from clearkey.http import Resp
        path = url.split("://", 1)[-1]
        path = path[path.index("/"):] if "/" in path else "/"
        self.hits.append(path)
        body = self.routes.get(path)
        if body is None:
            return Resp(404, {"Content-Type": "x"}, b"nope", url)
        return Resp(200, {"Content-Type": "application/octet-stream"}, body, url)


def _ctx(client):
    return Ctx(root="https://ex.test", base_url="https://ex.test/", home=None, client=client)


def test_parse_index_et_tree():
    sha = "a" * 40
    idx = _index([(".env", sha)])
    assert gitdump._parse_index(idx) == [(".env", sha)]
    tree = b"100644 .env\0" + bytes.fromhex(sha) + b"40000 sub\0" + bytes.fromhex("b" * 40)
    parsed = gitdump._parse_tree(tree)
    assert (".env", sha, False) in parsed and ("sub", "b" * 40, True) in parsed


def test_git_reconstruit_fichier_suivi():
    blobsha, blobz = _obj("blob", b"MAIL_HOST=smtp.ex.com\nMAIL_PASSWORD=Trkd-Secret-9\n")
    routes = {
        "/.git/HEAD": b"ref: refs/heads/main\n",
        "/.git/index": _index([(".env", blobsha)]),
        f"/.git/objects/{blobsha[:2]}/{blobsha[2:]}": blobz,
    }
    cli = FakeGit(routes)
    blobs, findings, errors = gitdump.collect(_ctx(cli))
    assert any(f.rule == "GIT_DIR_EXPOSED" for f in findings)
    found = []
    for b in blobs:
        found += detect.scan_blob(b, None)
    assert any("SMTP" in f.rule or "CREDENTIAL" in f.rule for f in found), [f.rule for f in found]


def test_git_reconstruit_secret_dans_lhistorique():
    # Secret ABSENT de l'arbre courant, présent dans un commit via logs/HEAD.
    blobsha, blobz = _obj("blob", b"SMTP_PASSWORD=OldLeakedPass2024\n")
    treepayload = b"100644 .env\0" + bytes.fromhex(blobsha)
    treesha, treez = _obj("tree", treepayload)
    commitpayload = f"tree {treesha}\nauthor x <x@x> 0 +0000\n\nmsg\n".encode()
    commitsha, commitz = _obj("commit", commitpayload)
    routes = {
        "/.git/HEAD": b"ref: refs/heads/main\n",
        "/.git/logs/HEAD": f"0000 {commitsha} x <x@x> 0 +0000\tcommit\n".encode(),
        f"/.git/objects/{commitsha[:2]}/{commitsha[2:]}": commitz,
        f"/.git/objects/{treesha[:2]}/{treesha[2:]}": treez,
        f"/.git/objects/{blobsha[:2]}/{blobsha[2:]}": blobz,
    }
    cli = FakeGit(routes)
    blobs, findings, errors = gitdump.collect(_ctx(cli))
    found = []
    for b in blobs:
        found += detect.scan_blob(b, None)
    assert any("SMTP" in f.rule or "CREDENTIAL" in f.rule for f in found), [f.rule for f in found]


def test_pas_de_git_rien():
    cli = FakeGit({})                       # /.git/HEAD -> 404
    blobs, findings, errors = gitdump.collect(_ctx(cli))
    assert blobs == [] and findings == []
