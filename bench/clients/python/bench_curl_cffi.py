"""curl_cffi through its requests-style Session and its AsyncSession."""

from curl_cffi import requests
from curl_cffi.requests import AsyncSession

import harness

PROFILE = "chrome154"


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


if __name__ == "__main__":
    harness.main(Client())
