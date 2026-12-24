import asyncio
import json

import pytest

import twinr
import twinr.blocking
from twinr import Hollow, Ok, Throttled, Walled, errors

from conftest import PAGE, Server, Socks


def session(server: Server, timeout: float | None = None) -> twinr.Session:
    return twinr.Session(browser="chrome", os="linux", roots=server.roots, timeout=timeout, allow_private_addresses=True)


def blocking(server: Server) -> twinr.blocking.Session:
    return twinr.blocking.Session(browser="chrome", os="linux", roots=server.roots, allow_private_addresses=True)


async def test_async_get_returns_the_page(server: Server) -> None:
    async with session(server) as opened:
        page = await opened.get(server.url + "/")
    assert (page.status, page.content, page.text) == (200, PAGE, PAGE.decode())
    assert page.url == server.url + "/"
    assert page.header("Content-Type") == "text/html"
    assert ("content-type", "text/html") in page.headers
    assert page.verdict == Ok()


def test_blocking_get_returns_the_page_and_follows_redirects(server: Server) -> None:
    with blocking(server) as opened:
        page = opened.get(server.url + "/redirect")
    assert (page.status, page.url, page.content) == (200, server.url + "/", PAGE)


def test_verdicts_match_by_class(server: Server) -> None:
    opened = blocking(server)
    seen: list[tuple[str, str | float | None]] = []
    for path in ["/throttled", "/walled", "/hollow"]:
        match opened.get(server.url + path).verdict:
            case Throttled(retry_after=seconds):
                seen.append(("throttled", seconds))
            case Walled(vendor=vendor, signal=signal):
                seen.append((vendor, signal))
            case Hollow():
                seen.append(("hollow", None))
    assert seen == [("throttled", 7.0), ("cloudflare", "cf-mitigated"), ("hollow", None)]


def test_requests_carry_the_method_body_and_headers_given(server: Server) -> None:
    page = blocking(server).request("POST", server.url + "/echo", headers={"x-trace": "1"}, body="a=b")
    seen = json.loads(page.content)
    assert (seen["method"], seen["body"]) == ("POST", "a=b")
    names = [name for name, _ in seen["headers"]]
    assert ["x-trace", "1"] in seen["headers"]
    assert names.index("user-agent") < names.index("x-trace")


async def test_firefox_sends_its_user_agent_and_no_client_hints(server: Server) -> None:
    opened = twinr.Session(browser="firefox", os="linux", roots=server.roots, allow_private_addresses=True)
    async with opened:
        page = await opened.get(server.url + "/echo")
    sent = dict(json.loads(page.content)["headers"])
    assert "Firefox/" in sent["user-agent"]
    assert not [name for name in sent if name.startswith("sec-ch-ua")]


def chrome_agent(major: int) -> str:
    return f"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"


async def test_a_browsers_user_agent_picks_its_persona(server: Server) -> None:
    async with session(server) as named:
        by_name = dict(json.loads((await named.get(server.url + "/echo")).content)["headers"])
    major = int(by_name["user-agent"].split("Chrome/")[1].split(".")[0])
    data = {"brands": [{"brand": name, "version": str(major)} for name in ("Google Chrome", "Chromium")], "mobile": False, "platform": "Linux"}
    opened = twinr.Session(
        user_agent=chrome_agent(major),
        user_agent_data=data,
        user_agent_hints={"sec-ch-ua-mobile": "?0"},
        roots=server.roots,
        allow_private_addresses=True,
    )
    async with opened:
        by_agent = dict(json.loads((await opened.get(server.url + "/echo")).content)["headers"])
    assert by_agent == by_name
    twinr.blocking.Session(user_agent=chrome_agent(major), user_agent_data=json.dumps(data))
    with pytest.raises(errors.UserAgent) as edge:
        twinr.Session(user_agent=chrome_agent(major) + " YaBrowser/25.0.0.0")
    assert (edge.value.reason, edge.value.product, edge.value.base) == ("derived", "YaBrowser", "chrome")
    with pytest.raises(errors.UserAgent) as mobile:
        twinr.Session(user_agent=chrome_agent(major), user_agent_hints={"sec-ch-ua-mobile": "?1"})
    assert (mobile.value.reason, mobile.value.product) == ("mobile", None)
    with pytest.raises(errors.NoProfile):
        twinr.Session(user_agent=chrome_agent(99))
    with pytest.raises(errors.Conflict):
        twinr.Session(user_agent=chrome_agent(major), browser="chrome", os="linux")  # type: ignore[call-overload]


async def test_many_requests_share_one_session(server: Server) -> None:
    opened = session(server)
    pages = await asyncio.gather(*(opened.get(server.url + "/") for _ in range(200)))
    assert {page.status for page in pages} == {200}


async def test_cancelling_a_request_leaves_the_session_usable(server: Server) -> None:
    opened = session(server)
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(opened.get(server.url + "/slow"), 0.2)
    assert (await opened.get(server.url + "/")).status == 200


async def test_failures_raise_the_variant_with_its_fields(server: Server) -> None:
    with pytest.raises(errors.Timeout) as timed_out:
        await session(server, timeout=0.2).get(server.url + "/slow")
    assert isinstance(timed_out.value, TimeoutError)
    with pytest.raises(errors.UnsupportedScheme):
        await session(server).get("ftp://localhost/")
    with pytest.raises(errors.NoProfile) as missing:
        twinr.Session(browser="chrome", os="linux", version=99)
    assert (missing.value.os, missing.value.version, missing.value.oldest) == ("linux", 99, 155)
    with pytest.raises(errors.Conflict):
        blocking(server).get(server.url + "/", headers={"user-agent": "curl/8"})


async def test_a_private_host_raises_private_address_unless_allowed(server: Server) -> None:
    guarded = twinr.Session(browser="chrome", os="linux", roots=server.roots)
    with pytest.raises(errors.PrivateAddress) as refused:
        await guarded.get(server.url + "/")
    assert (refused.value.host, refused.value.via) == ("localhost", None)


def test_unknown_names_and_closed_sessions_fail_plainly(server: Server) -> None:
    with pytest.raises(ValueError, match="no browser 'chorme'"):
        twinr.Session(browser="chorme", os="linux")  # type: ignore[call-overload]
    with pytest.raises(TypeError, match="unexpected keyword argument 'retry'"):
        twinr.blocking.Session(browser="chrome", os="linux", retry=3)  # type: ignore[call-overload]
    opened = blocking(server)
    opened.close()
    with pytest.raises(RuntimeError, match="closed"):
        opened.get(server.url + "/")


def test_sessions_work_across_event_loops(server: Server) -> None:
    opened = session(server)

    async def fetch() -> twinr.Response:
        return await opened.get(server.url + "/")

    for _ in range(2):
        assert asyncio.run(fetch()).status == 200


def test_a_socks5h_proxy_with_a_login_carries_the_request(server: Server, socks: Socks) -> None:
    proxy = f"socks5h://alice:s3cret@127.0.0.1:{socks.port}"
    opened = twinr.blocking.Session(
        browser="chrome", os="linux", roots=server.roots, allow_private_addresses=True, proxy=proxy
    )
    assert opened.get(server.url + "/").content == PAGE
    assert socks.asked == ["localhost:" + server.url.rsplit(":", 1)[1]]
    wrong = twinr.blocking.Session(
        browser="chrome", os="linux", roots=server.roots, allow_private_addresses=True,
        proxy=f"socks5h://alice:nope@127.0.0.1:{socks.port}",
    )
    with pytest.raises(errors.ProxyRefused) as refused:
        wrong.get(server.url + "/")
    assert refused.value.status == 407


def test_a_proxy_twinr_cannot_use_raises_invalid_proxy() -> None:
    with pytest.raises(errors.InvalidProxy):
        twinr.blocking.Session(browser="chrome", os="linux", proxy="ftp://127.0.0.1:1")


def test_text_is_decoded_by_the_charset(server: Server) -> None:
    assert blocking(server).get(server.url + "/shift-jis").text == "日本語"
