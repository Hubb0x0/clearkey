"""Couche HTTP/furtivité globale : UA effectif, en-têtes de base, TLS, proxy,
délai (throttle/stealth). Teste le comportement réel de construction du client,
pas des mocks."""
import ssl
from types import SimpleNamespace

from clearkey import http


def _opts(**kw):
    base = dict(timeout=15, delay=0.0, user_agent="", random_user_agent=False,
                headers=[], cookie="", proxy="", insecure=False, throttle=0,
                stealth=False)
    base.update(kw)
    return SimpleNamespace(**base)


def test_effective_ua_fixed_wins():
    assert http.effective_ua(_opts(user_agent="MonBot/1")) == "MonBot/1"


def test_effective_ua_random_is_from_pool():
    ua = http.effective_ua(_opts(random_user_agent=True))
    assert ua in http.UA_POOL


def test_effective_ua_default_is_clearkey():
    assert http.effective_ua(_opts()) == http.UA


def test_from_opts_throttle_sets_delay():
    c = http.Http.from_opts(_opts(throttle=500))
    assert c.delay == 0.5


def test_from_opts_stealth_sets_delay_when_no_throttle():
    c = http.Http.from_opts(_opts(stealth=True))
    assert c.delay == 1.0


def test_from_opts_plain_keeps_opts_delay():
    c = http.Http.from_opts(_opts(delay=0.25))
    assert c.delay == 0.25


def test_base_headers_carry_ua_cookie_and_extra():
    c = http.Http(ua="MonBot/1", cookie="a=b; c=d",
                  headers={"X-Audit": "clearkey"})
    assert c._base["User-Agent"] == "MonBot/1"
    assert c._base["Cookie"] == "a=b; c=d"
    assert c._base["X-Audit"] == "clearkey"


def test_from_opts_parses_header_list():
    c = http.Http.from_opts(_opts(headers=["X-Audit: clearkey", "X-Env: test"]))
    assert c._base["X-Audit"] == "clearkey"
    assert c._base["X-Env"] == "test"


def test_insecure_disables_tls_verification():
    c = http.Http.from_opts(_opts(insecure=True))
    assert c._ctx.verify_mode == ssl.CERT_NONE and c._ctx.check_hostname is False


def test_plain_keeps_tls_verification():
    c = http.Http.from_opts(_opts())
    assert c._ctx.verify_mode == ssl.CERT_REQUIRED


def test_explicit_proxy_forces_urllib_path():
    c = http.Http.from_opts(_opts(proxy="http://127.0.0.1:8080"))
    assert c._proxied is True
