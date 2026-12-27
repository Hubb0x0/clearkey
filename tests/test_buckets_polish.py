from clearkey.sources import Ctx, buckets
from tests.conftest import FakeResp, FakeHttp


def _ctx(client, **kw):
    base = dict(root="https://ex.test", base_url="https://ex.test/", home=None, client=client)
    base.update(kw)
    return Ctx(**base)


def test_candidates_default_targeted_vs_aggressive():
    default = buckets.candidates("fructo.app")
    aggr = buckets.candidates("fructo.app", aggressive=True)
    assert "fructo" in default and "fructo-backup" in default
    assert "assets" not in default                 # pas de nom générique par défaut
    assert "assets" in aggr and len(aggr) > len(default)
    # tous les candidats par défaut contiennent la base → appartenance fiable
    assert all("fructo" in n for n in default)


def test_generic_bucket_is_low_confidence_owned_is_high():
    xml = b"<ListBucketResult></ListBucketResult>"

    def route(url, method):
        if url == "https://ex-assets.s3.amazonaws.com/":   # contient la base "ex"
            return FakeResp(body=xml, ctype="application/xml")
        if url == "https://assets.s3.amazonaws.com/":      # générique, non lié
            return FakeResp(body=xml, ctype="application/xml")
        return None

    _, findings, _ = buckets.collect(_ctx(FakeHttp(route), do_buckets=True,
                                          bucket_aggressive=True, bucket_max_requests=1000))
    by_name = {f.title.split(": ", 1)[1].split(" ")[0]: f for f in findings}
    assert by_name["ex-assets"].confidence == "high" and by_name["ex-assets"].severity == "HIGH"
    assert by_name["assets"].confidence == "low" and by_name["assets"].severity == "MEDIUM"


def test_object_cap_respected_and_breaks_outer_loop():
    keys = "".join(f"<Key>config{i}.env</Key>" for i in range(6))
    xml = f"<ListBucketResult>{keys}</ListBucketResult>".encode()

    def route(url, method):
        if url == "https://ex.s3.amazonaws.com/":
            return FakeResp(body=xml, ctype="application/xml")
        if url.endswith(".env"):
            return FakeResp(body=b"MAILGUN_PASSWORD=secretvalue123", ctype="text/plain")
        return None

    client = FakeHttp(route)
    blobs, findings, _ = buckets.collect(_ctx(client, do_buckets=True, bucket_max_objects=2))
    assert len(blobs) == 2                                  # cap respecté
    obj_calls = [u for u, m in client.calls if u.endswith(".env")]
    assert len(obj_calls) == 2                              # on n'a pas récupéré les 6


def test_request_cap_limits_listing_probes():
    def route(url, method):
        return None  # rien n'existe : chaque sonde est une requête « vide »

    client = FakeHttp(route)
    buckets.collect(_ctx(client, do_buckets=True, bucket_max_requests=3))
    assert len(client.calls) == 3                           # plafond prévisible
