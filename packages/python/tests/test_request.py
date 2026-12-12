import json
from typing import Any

import pytest

import twinr
import twinr.blocking
from twinr import errors

from conftest import Server


def blocking(server: Server) -> twinr.blocking.Session:
    return twinr.blocking.Session(browser="chrome", os="linux", roots=server.roots, allow_private_addresses=True)


def echoed(page: twinr.Response) -> dict[str, Any]:
    seen: dict[str, Any] = json.loads(page.content)
    seen["headers"] = dict(seen["headers"])
    return seen


def test_params_form_json_and_auth_go_out_as_requests_sends_them(server: Server) -> None:
    opened = blocking(server)
    url = server.url + "/echo"

    seen = echoed(opened.get(url + "?a=1", params={"b": "x y", "n": 2}))
    assert (seen["method"], seen["query"]) == ("GET", "a=1&b=x+y&n=2")

    seen = echoed(opened.post(url, data={"name": "a b"}, auth=("ann", "pw")))
    assert (seen["body"], seen["headers"]["content-type"]) == ("name=a+b", "application/x-www-form-urlencoded")
    assert seen["headers"]["authorization"] == "Basic YW5uOnB3"

    seen = echoed(opened.put(url, json={"k": [1, "é"]}, bearer="tok"))
    assert (seen["body"], seen["headers"]["content-type"]) == ('{"k":[1,"é"]}', "application/json")
    assert seen["headers"]["authorization"] == "Bearer tok"

    seen = echoed(opened.patch(url, data=b"raw", headers={"content-type": "text/plain"}))
    assert (seen["method"], seen["body"], seen["headers"]["content-type"]) == ("PATCH", "raw", "text/plain")

    seen = echoed(opened.delete(url, params=[("x", "1"), ("x", "2")]))
    assert (seen["method"], seen["query"]) == ("DELETE", "x=1&x=2")
    assert opened.head(url).content == b""
    assert echoed(opened.options(url))["method"] == "OPTIONS"


async def test_async_sessions_take_the_same_arguments(server: Server) -> None:
    async with twinr.Session(browser="chrome", os="linux", roots=server.roots, allow_private_addresses=True) as opened:
        page = await opened.post(server.url + "/echo", json=[1, 2], params={"q": "1"})
        stopped = await opened.get(server.url + "/redirect", allow_redirects=False)
        with pytest.raises(errors.Timeout):
            await opened.get(server.url + "/slow", timeout=0.2)
    assert (echoed(page)["body"], echoed(page)["query"]) == ("[1,2]", "q=1")
    assert (stopped.status, stopped.header("location")) == (302, "/")


def test_redirect_limits_and_bad_arguments_fail_plainly(server: Server) -> None:
    opened = blocking(server)
    with pytest.raises(errors.TooManyRedirects):
        opened.get(server.url + "/redirect", max_redirects=0)
    with pytest.raises(ValueError):
        opened.post(server.url + "/echo", json=float("nan"))
    with pytest.raises(TypeError, match="unexpected keyword argument 'verify_ssl'"):
        opened.get(server.url + "/", verify_ssl=False)  # type: ignore[call-arg]
