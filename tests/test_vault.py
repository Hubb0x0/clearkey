"""Coffre chiffré : aller-retour, mauvais mot de passe, altération, et CLI."""
import types

import pytest

from clearkey import cli, vault


def test_roundtrip_dechiffre_identique():
    pt = b"SMTP_PASS=secret-mail\nAWS_SECRET_ACCESS_KEY=wJalrXUtn\n"
    blob = vault.seal(pt, "mon mot de passe")
    assert vault.open_vault(blob, "mon mot de passe") == pt


def test_rien_en_clair_dans_le_fichier():
    blob = vault.seal(b"SMTP_PASS=TopSecret123", "pw")
    assert b"SMTP_PASS" not in blob and b"TopSecret123" not in blob


def test_mauvais_mot_de_passe_refuse():
    blob = vault.seal(b"donnee", "bon")
    with pytest.raises(vault.VaultError):
        vault.open_vault(blob, "mauvais")


def test_alteration_detectee():
    blob = vault.seal(b"donnee-sensible", "pw")
    lines = blob.decode().split("\n")
    for i, ln in enumerate(lines):          # corrompt un caractère de la charge base64
        if ln and not ln.startswith(("clearkey", "#")):
            lines[i] = ("A" if ln[0] != "A" else "B") + ln[1:]
            break
    with pytest.raises(vault.VaultError):
        vault.open_vault("\n".join(lines).encode(), "pw")


def test_pas_un_coffre():
    with pytest.raises(vault.VaultError):
        vault.open_vault(b"juste du texte ordinaire\n", "pw")


def test_mot_de_passe_vide_refuse():
    with pytest.raises(vault.VaultError):
        vault.seal(b"x", "")


def test_ecrire_coffre_puis_rouvrir(tmp_path):
    args = types.SimpleNamespace(vault=str(tmp_path / "coffre.ckv"), vault_pass="secret")
    reveal = [("http://a/.env", "DB_PASS=abc123", ["db.host"], "HIGH", "DB", "mdp")]
    cli._write_vault(args, reveal)
    clear = vault.open_vault((tmp_path / "coffre.ckv").read_bytes(), "secret").decode()
    assert "DB_PASS=abc123" in clear and "VRAIS SECRETS" in clear


def test_cli_ouvrir_coffre(tmp_path, capsys):
    pt = cli._cleartext_report(
        [("http://a/.env", "SMTP_PASS=x", ["m"], "HIGH", "SMTP", "id")]).encode()
    p = tmp_path / "c.ckv"
    p.write_bytes(vault.seal(pt, "pw123"))
    rc = cli.main(["--ouvrir-coffre", str(p), "--vault-pass", "pw123"])
    err = capsys.readouterr().err
    assert rc == 0 and "SMTP_PASS=x" in err and "VRAIS SECRETS" in err


def test_cli_ouvrir_coffre_mauvais_mdp(tmp_path, capsys):
    p = tmp_path / "c.ckv"
    p.write_bytes(vault.seal(b"data", "pw"))
    rc = cli.main(["--ouvrir-coffre", str(p), "--vault-pass", "faux"])
    assert rc == 2
