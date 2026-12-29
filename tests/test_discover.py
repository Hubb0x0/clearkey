"""Découverte de sous-domaines via crt.sh (Certificate Transparency)."""
import json

from clearkey import discover
from clearkey.http import Resp, host_of, normalize


class FakeCrt:
    def __init__(self, rows, status=200):
        self.body = json.dumps(rows).encode()
        self.status = status
        self.hits = []

    def fetch(self, url, follow=True):
        self.hits.append(url)
        return Resp(self.status, {"Content-Type": "application/json"}, self.body, url)


def test_registrable():
    assert discover.registrable("www.example.com") == "example.com"
    assert discover.registrable("a.b.example.co.uk") == "example.co.uk"
    assert discover.registrable("example.com") == "example.com"


def test_subdomains_parse_et_dedup():
    rows = [
        {"name_value": "dev.ex.com\n*.ex.com", "common_name": "api.ex.com"},
        {"name_value": "dev.ex.com", "common_name": "autre.org"},   # doublon + hors domaine
    ]
    cli = FakeCrt(rows)
    subs = discover.subdomains("ex.com", cli)
    assert "dev.ex.com" in subs and "api.ex.com" in subs
    assert "ex.com" in subs                      # le *.ex.com -> ex.com conservé
    assert "autre.org" not in subs               # hors domaine ignoré
    assert subs.count("dev.ex.com") == 1         # dédupliqué


def test_expand_ajoute_les_nouveaux_sous_domaines():
    rows = [{"name_value": "dev.ex.com\nstaging.ex.com\nwww.ex.com"}]
    cli = FakeCrt(rows)
    extra = discover.expand(["https://www.ex.com/"], cli, host_of, normalize)
    assert "https://dev.ex.com/" in extra and "https://staging.ex.com/" in extra
    assert "https://www.ex.com/" not in extra     # déjà une cible → pas redonné


def test_subdomains_echec_renvoie_vide():
    assert discover.subdomains("ex.com", FakeCrt([], status=503)) == []
