"""twinr behind curl_cffi's `requests` API: change `from curl_cffi import requests` to
`from twinr import requests`. It covers the common part of that API, and an argument it does not
have raises `NotImplementedError`. The package's readme lists what differs."""

from typing import Any

from twinr.requests import exceptions, exceptions as errors
from twinr.requests.exceptions import RequestsError
from twinr.requests.models import Headers, Response
from twinr.requests.session import AsyncSession, Session

__all__ = [
    "AsyncSession", "Headers", "RequestsError", "Response", "Session", "delete", "errors", "exceptions", "get", "head",
    "options", "patch", "post", "put", "request",
]


def request(method: str, url: str, *, twinr_options: Any = None, **options: Any) -> Response:
    """Sends one request in a session of its own, as curl_cffi does."""
    with Session(twinr_options=twinr_options) as session:
        return session.request(method, url, **options)


def get(url: str, **options: Any) -> Response:
    return request("GET", url, **options)


def head(url: str, **options: Any) -> Response:
    return request("HEAD", url, **options)


def post(url: str, **options: Any) -> Response:
    return request("POST", url, **options)


def put(url: str, **options: Any) -> Response:
    return request("PUT", url, **options)


def patch(url: str, **options: Any) -> Response:
    return request("PATCH", url, **options)


def delete(url: str, **options: Any) -> Response:
    return request("DELETE", url, **options)


def options(url: str, **options: Any) -> Response:
    return request("OPTIONS", url, **options)
