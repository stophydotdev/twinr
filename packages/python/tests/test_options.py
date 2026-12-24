import json

import pytest

import twinr
import twinr.blocking
from twinr import errors

from conftest import FLAKY, HINTED, Server


def opened(server: Server, **options: object) -> twinr.blocking.Session:
    return twinr.blocking.Session(  # type: ignore[no-any-return]
        browser="chrome", os="linux", roots=server.roots, allow_private_addresses=True, **options  # type: ignore[call-overload]
    )


def test_timeout_body_size_and_redirect_limits_raise_their_errors(server: Server) -> None:
    with pytest.raises(errors.Timeout):
        opened(server, timeout=0.2).get(server.url + "/slow")
    with pytest.raises(errors.BodyTooLarge) as large:
        opened(server, max_body_size=10).get(server.url + "/")
    assert large.value.limit == 10
    with pytest.raises(errors.TooManyRedirects):
        opened(server, max_redirects=0).get(server.url + "/redirect")
    for timeout in [-1, 1e19, float("nan")]:
        with pytest.raises(ValueError, match="not a duration"):
            opened(server, connect_timeout=timeout)
        with pytest.raises(ValueError, match="not a duration"):
            opened(server, body_idle_timeout=timeout)
    with pytest.raises(OverflowError):
        opened(server, retries=-1)


def test_redirect_picks_which_redirects_are_followed(server: Server) -> None:
    manual = opened(server, redirect="manual", sensitive_headers=["x-api-key"])
    assert manual.get(server.url + "/redirect").status == 302
    same = opened(server, redirect="same-origin")
    assert same.get(server.url + "/redirect").status == 200
    with pytest.raises(ValueError, match="no redirect 'never'"):
        opened(server, redirect="never")


def test_the_header_timeout_and_body_budget_errors_are_errors_of_their_own() -> None:
    assert issubclass(errors.HeaderTimeout, errors.Error)
    assert issubclass(errors.HeaderTimeout, TimeoutError)
    assert not issubclass(errors.HeaderTimeout, errors.Timeout)
    assert issubclass(errors.BodyIdleTimeout, errors.Error)
    assert issubclass(errors.BodyIdleTimeout, TimeoutError)
    assert issubclass(errors.BodyBudgetExceeded, errors.Error)
    assert set(errors.BodyBudgetExceeded.__annotations__) == {"limit", "requested", "available"}


def test_retries_zero_returns_a_gateway_failure_the_default_tries_again(server: Server) -> None:
    FLAKY.clear()
    assert opened(server, retries=0).get(server.url + "/flaky").status == 502
    FLAKY.clear()
    assert opened(server).get(server.url + "/flaky").status == 200


def test_a_shared_limiter_learns_from_a_throttle_and_holds_back_other_sessions(server: Server) -> None:
    limiter = twinr.Limiter(max=8)
    assert limiter.snapshot("localhost", "api") is None
    assert opened(server, limiter=limiter, lane="api").get(server.url + "/throttled").status == 429
    seen = limiter.snapshot("localhost", "api")
    assert seen is not None
    assert (seen.limit, seen.in_flight) == (4, 0)
    assert seen.paused_for is not None and 5 < seen.paused_for <= 7
    assert seen.since_backoff is not None and seen.since_backoff < 5
    assert seen.baseline is None
    with pytest.raises(errors.Overloaded) as held:
        opened(server, limiter=limiter, lane="api", timeout=1).get(server.url + "/")
    assert (held.value.site, held.value.lane) == ("localhost", "api")
    assert opened(server, limiter=limiter, lane="other").get(server.url + "/").status == 200
    held_back = opened(server, limiter=limiter, lane="api", timeout=1)
    assert held_back.get(server.url + "/", lane="other").status == 200
    with pytest.raises(ValueError, match="lane needs a limiter"):
        opened(server, lane="api")


def test_cookies_a_browser_exported_import_and_come_back_out(server: Server) -> None:
    session = opened(server)
    clearance: twinr.Cookie = {
        "name": "cf_clearance", "value": "abc", "domain": "localhost", "path": "/",
        "expires": 4102444800, "httpOnly": True, "secure": True, "sameSite": "None", "size": 15,  # type: ignore[typeddict-unknown-key]
    }
    session.import_cookies([clearance])
    exported = session.export_cookies()
    assert [(cookie["name"], cookie["domain"], cookie.get("sameSite")) for cookie in exported] == [
        ("cf_clearance", "localhost", "None")
    ]
    french = json.loads(session.get(server.url + "/echo", locale="fr-FR").text)["headers"]
    assert ["accept-language", "fr-FR,fr;q=0.9"] in french
    sent = json.loads(session.get(server.url + "/echo").text)["headers"]
    assert ["cookie", "cf_clearance=abc"] in sent
    with pytest.raises(errors.Cookie):
        session.import_cookies([{"name": "x", "value": "y", "domain": "a b"}])
    with pytest.raises(errors.Cookie):
        session.import_cookies([{"value": "no name"}])  # type: ignore[typeddict-item]
    assert len(session.export_cookies()) == 1
    partitioned: twinr.Cookie = {
        "name": "p", "value": "1", "domain": "example.com", "secure": True, "partitionKey": "https://example.com",
    }
    session.import_cookies([partitioned])
    keys = [cookie.get("partitionKey") for cookie in session.export_cookies() if cookie["name"] == "p"]
    assert keys == [{"topLevelSite": "https://example.com", "hasCrossSiteAncestor": False}]


def test_a_resolve_pin_is_dialed_without_dns_and_still_passes_the_private_address_check(server: Server) -> None:
    pins = {"localhost": ["127.0.0.1"]}
    assert opened(server, resolve=pins).get(server.url + "/").status == 200
    guarded = twinr.blocking.Session(browser="chrome", os="linux", roots=server.roots, resolve=pins)
    with pytest.raises(errors.PrivateAddress):
        guarded.get(server.url + "/")
    with pytest.raises(ValueError, match="resolve: localhost needs IP addresses"):
        opened(server, resolve={"localhost": ["not an address"]})


def test_a_session_sharing_a_hint_memory_sends_the_hints_an_origin_asked_an_earlier_one_for(server: Server) -> None:
    memory = twinr.HintMemory()
    first = opened(server, hint_memory=memory).get(server.url + "/hinted")
    assert (len(HINTED), len(memory)) == (2, 1)
    second = opened(server, hint_memory=memory).get(server.url + "/hinted")
    assert len(HINTED) == 3
    for page in (first, second):
        sent = dict(json.loads(page.content)["headers"])
        assert (sent["sec-ch-ua-arch"], sent["sec-ch-ua-bitness"]) == ('"x86"', '"64"')
