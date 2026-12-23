"""What `twinr.requests` raises, by the names curl_cffi gives them, and how twinr's errors map."""

from typing import TYPE_CHECKING

from twinr import errors

if TYPE_CHECKING:
    from twinr.requests.models import Response


class RequestException(OSError):
    """Why a request failed. `response` is the answer it failed on, if one came."""

    code = 0

    def __init__(self, message: str, code: int = 0, response: "Response | None" = None) -> None:
        super().__init__(message)
        self.code = code
        self.response = response


RequestsError = RequestException


class SessionClosed(RequestException):
    """The session is closed."""


class ImpersonateError(RequestException):
    """twinr has no profile for this `impersonate`."""


class HTTPError(RequestException):
    """`raise_for_status` met a status outside 200 to 399."""


class ConnectionError(RequestException):  # noqa: A001
    """The connection failed."""


class DNSError(ConnectionError):
    """The host did not resolve."""


class SSLError(ConnectionError):
    """The TLS handshake failed."""


class CertificateVerifyError(SSLError):
    """The certificate did not verify."""


class ProxyError(RequestException):
    """The proxy failed or refused."""


class Timeout(RequestException):
    """The request took too long."""


class ConnectTimeout(ConnectionError, Timeout):
    """Connecting took too long."""


class TooManyRedirects(RequestException):
    """The request was redirected too often."""


class InvalidURL(RequestException, ValueError):
    """The URL is none."""


class InvalidSchema(RequestException, ValueError):
    """The URL is not `http` or `https`."""


class InvalidHeader(RequestException, ValueError):
    """A header twinr sets itself or cannot send."""


class ContentDecodingError(RequestException):
    """The body did not decode."""


_NAMES: "dict[type[Exception], type[RequestException]]" = {
    errors.NoProfile: ImpersonateError,
    errors.ConnectTimeout: ConnectTimeout,
    errors.NoSuchHost: DNSError,
    errors.ResolverUnavailable: DNSError,
    errors.Tls: SSLError,
    errors.InvalidProxy: ProxyError,
    errors.ProxyRefused: ProxyError,
    errors.ProxyFailed: ProxyError,
    errors.TooManyRedirects: TooManyRedirects,
    errors.InvalidUrl: InvalidURL,
    errors.UnsupportedScheme: InvalidSchema,
    errors.InvalidHeader: InvalidHeader,
    errors.Conflict: InvalidHeader,
    errors.Decode: ContentDecodingError,
    errors.Io: ConnectionError,
    errors.H1: ConnectionError,
    errors.H2: ConnectionError,
}


def renamed(error: errors.Error) -> RequestException:
    """`error` by curl_cffi's name for it."""
    kind = _NAMES.get(type(error))
    if kind is None:
        kind = Timeout if isinstance(error, TimeoutError) else RequestException
    if kind is SSLError and "certificate" in str(error).lower():
        kind = CertificateVerifyError
    return kind(str(error))
