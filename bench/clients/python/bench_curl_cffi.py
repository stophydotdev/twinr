"""curl_cffi through its requests-style Session and its AsyncSession."""

from curl_cffi import CurlOpt, requests
from curl_cffi.requests import AsyncSession

import harness

PROFILE = "chrome154"
IPV4_ONLY = 1
"""libcurl's CURL_IPRESOLVE_V4. Alone among the clients, curl races IPv6 first on a host whose only
IPv6 address is a ULA, where the system's address order and Chrome pick IPv4; live sites would
otherwise judge it from another address."""


class Client:
    def blocking_session(self, ca):
        return requests.Session(impersonate=PROFILE, verify=ca)

    def blocking_get(self, session, url):
        response = session.get(url)
        return response.status_code, len(response.content)

    def async_session(self, ca, in_flight):
        return AsyncSession(impersonate=PROFILE, verify=ca, max_clients=in_flight)

    async def async_get(self, session, url):
        response = await session.get(url)
        return response.status_code, len(response.content)

    def peet(self):
        return requests.get("https://tls.peet.ws/api/all", impersonate=PROFILE, timeout=30).text

    def page(self, url):
        session = requests.Session(impersonate=PROFILE, curl_options={CurlOpt.IPRESOLVE: IPV4_ONLY},
                                   proxy=harness.PROXY)
        response = session.get(url, timeout=30)
        return response.status_code, response.url, response.headers.multi_items(), response.content


if __name__ == "__main__":
    harness.main(Client())
