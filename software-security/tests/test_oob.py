import httpx

from agent.oob import OOBListener
from agent.verifier import verify_ssrf_oob


def test_listener_records_a_callback():
    lis = OOBListener()
    try:
        token = lis.new_token()
        assert not lis.was_hit(token)
        httpx.get(lis.callback_url(token), timeout=5)   # stand in for the target
        assert lis.wait_for(token, timeout=5)
        assert lis.hit(token)["path"].startswith("/cb")
    finally:
        lis.close()


def test_ssrf_verified_when_target_fetches_callback():
    lis = OOBListener()
    try:
        # a fake "vulnerable" target: given ?url=, it fetches that url
        def send(request_url):
            from urllib.parse import urlsplit, parse_qs
            inner = parse_qs(urlsplit(request_url).query)["url"][0]
            httpx.get(inner, timeout=5)
            return httpx.Response(200)
        r = verify_ssrf_oob(send, lambda cb: f"http://target/fetch?url={cb}", lis)
        assert r.verified and r.method == "oob_listener"
    finally:
        lis.close()


def test_ssrf_not_verified_when_target_ignores_url():
    lis = OOBListener()
    try:
        def send(request_url):
            return httpx.Response(200)   # target does nothing
        r = verify_ssrf_oob(send, lambda cb: f"http://target/fetch?url={cb}", lis, timeout=1.0)
        assert not r.verified
    finally:
        lis.close()
