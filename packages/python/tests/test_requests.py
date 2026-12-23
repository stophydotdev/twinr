"""`twinr.requests` against the real curl_cffi, asking the same local server the same things."""

import asyncio
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

curl = pytest.importorskip("curl_cffi.requests")

from curl_cffi import CurlOpt  # noqa: E402

from twinr import Walled, requests  # noqa: E402
from twinr.requests._convert import chosen_proxy  # noqa: E402

from conftest import Server  # noqa: E402

LOCAL = {"allow_private_addresses": True, "resolve": {"shop.test": ["127.0.0.1"], "other.test": ["127.0.0.1"]}}
OWN = {"accept", "cache-control", "accept-encoding", "accept-language", "priority", "upgrade-insecure-requests", "user-agent", "te", "origin"}


@pytest.fixture
def shop(server: Server) -> str:
    """The server by a name like a real site's: curl_cffi sends `cookies` to no bare `localhost`."""
    return server.url.replace("localhost", "shop.test")


@pytest.fixture
def pair(server: Server, tmp_path: Path) -> "tuple[Any, Any]":
    bundle = tmp_path / "ca.pem"
    bundle.write_bytes(server.roots)
    ours = requests.Session(impersonate="chrome", verify=str(bundle), twinr_options=LOCAL)
    port = server.url.rpartition(":")[2]
    pinned = {CurlOpt.RESOLVE: [f"shop.test:{port}:127.0.0.1"]}
    return ours, curl.Session(impersonate="chrome", verify=str(bundle), curl_options=pinned)


def heard(page: Any) -> "tuple[Any, ...]":
    """What the server got, without the fields that are the browser's own."""
    got = page.json()
    fields = [(name, value) for name, value in got["headers"] if name not in OWN and not name.startswith("sec-")]
    return got["method"], got["target"], sorted(fields), got["body"]


SENT: "dict[str, tuple[str, str, dict[str, Any]]]" = {
    "plain": ("GET", "/echo", {}),
    "params": ("GET", "/echo?a=1&b=2", {"params": {"a": 9, "c": ["x", "y z"], "d": True}}),
    "odd url": ("GET", "/echo/é b%20c?q=ü|&r=%7E", {}),
    "pairs": ("GET", "/echo", {"params": [("a", 1), ("a", 2)]}),
    "json": ("POST", "/echo", {"json": {"é": [1, None]}}),
    "form": ("POST", "/echo", {"data": {"q": "a b", "n": 1}}),
    "form pairs": ("POST", "/echo", {"data": [("q", "a"), ("q", "b")]}),
    "text": ("POST", "/echo", {"data": "x=1"}),
    "bytes": ("PUT", "/echo", {"content": b"raw"}),
    "typed": ("POST", "/echo", {"data": "<a/>", "headers": {"Content-Type": "text/xml"}}),
    "patch form": ("PATCH", "/echo", {"data": {"a": 1}}),
    "delete": ("DELETE", "/echo", {}),
    "headers": ("GET", "/echo", {"headers": {"X-One": "1", "x-two": "2"}}),
    "auth": ("GET", "/echo", {"auth": ("user", "pässword")}),
    "cookies": ("GET", "/echo", {"cookies": {"a": "1", "b": "2"}}),
    "empty post": ("POST", "/echo", {}),
    "base64ish": ("GET", "/echo?x=a+b%2Bc", {"params": {"y": "+"}}),
    "cookie header": ("GET", "/echo", {"headers": {"Cookie": "a=1; b=2=3"}}),
    "secure cookie": ("GET", "/echo", {"cookies": {"__Secure-a": "1"}}),
    "number": ("GET", "/echo", {"headers": {"X-Number": 5}}),
    "303": ("POST", "/to-echo", {"data": {"a": 1}}),
}


@pytest.mark.parametrize("case", SENT)
def test_the_server_hears_the_same_request(pair: "tuple[Any, Any]", shop: str, case: str) -> None:
    method, path, options = SENT[case]
    ours, theirs = (heard(session.request(method, shop + path, **options)) for session in pair)
    assert ours == theirs


@pytest.mark.parametrize("path", ["/", "/missing", "/redirect", "/cookies", "/json-latin", "/throttled"])
@pytest.mark.parametrize("follow", [True, False])
def test_the_response_reads_the_same(pair: "tuple[Any, Any]", server: Server, path: str, follow: bool) -> None:
    ours, theirs = (session.get(server.url + path, allow_redirects=follow) for session in pair)
    for name in ("status_code", "ok", "url", "content", "text", "encoding", "charset_encoding", "is_redirect"):
        if name != "charset_encoding":
            assert getattr(ours, name) == getattr(theirs, name), name
    assert dict(ours.cookies) == dict(theirs.cookies)
    for name in ("content-type", "Location", "RETRY-AFTER", "none"):
        assert ours.headers.get(name) == theirs.headers.get(name)
    assert ours.headers.get_list("set-cookie") == theirs.headers.get_list("set-cookie")


FAILS: "dict[str, Callable[[Any, str], object]]" = {
    "Timeout": lambda session, url: session.get(url + "/slow", timeout=0.2),
    "TooManyRedirects": lambda session, url: session.get(url + "/loop"),
    "HTTPError": lambda session, url: session.get(url + "/missing").raise_for_status(),
    "ConnectionError": lambda session, url: session.get("https://localhost:1/"),
    "SessionClosed": lambda session, url: (session.close(), session.get(url)),
}


@pytest.mark.parametrize("name", FAILS)
def test_failures_have_the_same_names(pair: "tuple[Any, Any]", server: Server, name: str) -> None:
    for session, module in zip(pair, (requests, curl)):
        with pytest.raises(getattr(module.exceptions, name)) as failed:
            FAILS[name](session, server.url)
        assert isinstance(failed.value, module.exceptions.RequestException)


def test_a_session_keeps_its_headers_params_and_cookies(pair: "tuple[Any, Any]", server: Server) -> None:
    results = []
    for session in pair:
        session.headers["X-All"] = "1"
        session.params = {"key": "k"}
        session.get(server.url + "/cookies")
        results.append((heard(session.get(server.url + "/echo", headers={"x-all": "2"})), dict(session.cookies)))
    assert results[0] == results[1]


def test_the_module_functions_and_the_async_session_answer_alike(server: Server, tmp_path: Path) -> None:
    bundle = tmp_path / "ca.pem"
    bundle.write_bytes(server.roots)

    async def pages() -> "list[Any]":
        async with requests.AsyncSession(verify=str(bundle), twinr_options=LOCAL, max_clients=2) as session:
            return await asyncio.gather(*(session.post(server.url + "/echo", json=n) for n in range(5)))

    assert [page.json()["body"] for page in asyncio.run(pages())] == ["0", "1", "2", "3", "4"]
    page = requests.get(server.url + "/walled", impersonate="chrome", verify=str(bundle), twinr_options=LOCAL)
    assert isinstance(page.verdict, Walled)


def test_one_sites_cookies_never_reach_another(pair: "tuple[Any, Any]", shop: str) -> None:
    session = pair[0]
    session.get(shop + "/cookies")
    session.cookies = {**session.cookies, "x": "1"}
    other = session.get(shop.replace("shop", "other") + "/echo")
    assert dict(other.json()["headers"])["cookie"] == "x=1"
    assert session.cookies == {"a": "1", "b": '"two"', "x": "1"}


def test_the_first_requests_may_come_from_threads(pair: "tuple[Any, Any]", shop: str) -> None:
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda n: pair[0].get(shop + "/echo", cookies={f"c{n}": "1"}), range(8)))
    assert len(pair[0].cookies) == 8


def test_a_failed_request_leaves_the_session_as_it_was(pair: "tuple[Any, Any]", shop: str) -> None:
    session = pair[0]
    for refused in ({"verify": False}, {"verify": 0}, {"impersonate": "netscape"}):
        with pytest.raises((NotImplementedError, requests.RequestsError)):
            session.get(shop, **refused)
    with pytest.raises(requests.exceptions.TooManyRedirects):
        session.get(shop + "/redirect", max_redirects=0)
    assert session.get(shop, timeout=0, allow_redirects=None).ok


def test_twinr_options_hold_and_a_url_login_is_sent(pair: "tuple[Any, Any]", shop: str) -> None:
    session = requests.Session(verify=pair[0].verify, twinr_options={**LOCAL, "redirect": "manual", "timeout": 0.3})
    assert session.get(shop + "/redirect").status_code == 302
    with pytest.raises(requests.exceptions.Timeout):
        session.get(shop + "/slow")
    logged = session.get(shop.replace("//", "//me:p%40ss@") + "/echo").json()["headers"]
    assert ["authorization", "Basic bWU6cEBzcw=="] in logged


def test_the_proxy_is_the_one_curl_would_use(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("https_proxy", "http://env:1")
    monkeypatch.setenv("no_proxy", "near.test")
    chosen = {
        chosen_proxy("https://a.test/", {"http": "http://p:1"}, None, True): "http://env:1",
        chosen_proxy("https://near.test/", {}, None, True): None,
        chosen_proxy("https://a.test/", {}, None, False): None,
        chosen_proxy("https://a.test/", {"all": "socks5://old:pw@p:1"}, ("me", "a@b"), True): "socks5://me:a%40b@p:1",
        chosen_proxy("https://a.test/", {"all": "u:pw@p:1"}, None, True): "http://u:pw@p:1",
    }
    assert all(got == expected for got, expected in chosen.items())


def test_the_differences_the_readme_lists(pair: "tuple[Any, Any]", shop: str) -> None:
    trimmed, kept = [], []
    for session in pair:
        page = session.get(shop + "/echo", referer="https://other.test/path?q", cookies={"once": "1"})
        trimmed.append(dict(page.json()["headers"])["referer"])
        kept.append(dict(session.get(shop + "/echo").json()["headers"]).get("cookie"))
    assert trimmed == ["https://other.test/", "https://other.test/path?q"]
    assert kept == ["once=1", None]


def test_what_twinr_cannot_do_fails_instead_of_being_ignored(pair: "tuple[Any, Any]", server: Server) -> None:
    refused: "list[dict[str, Any]]" = [{"stream": True}, {"ja3": "771"}, {"files": {}}, {"cert": "a.pem"}, {"max_redirects": 3}]
    for options in refused:
        pair[0].get(server.url)
        with pytest.raises(NotImplementedError):
            pair[0].get(server.url, **options)
    with pytest.raises(NotImplementedError, match="always checks certificates"):
        requests.get(server.url, verify=False)
    for unknown in ("chrome99", "netscape"):
        with pytest.raises(requests.exceptions.RequestsError):
            requests.get(server.url, impersonate=unknown)
