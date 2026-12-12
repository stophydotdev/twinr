"""twinr's Python package through twinr.blocking.Session and twinr.Session."""

from pathlib import Path

import twinr
import twinr.blocking

import harness

PROFILE = {"browser": "chrome", "os": harness.OS}


class Client:
    def blocking_session(self, ca):
        return twinr.blocking.Session(**PROFILE, roots=Path(ca).read_bytes(), allow_private_addresses=True)

    def blocking_get(self, session, url):
        response = session.get(url)
        return response.status, len(response.content)

    def async_session(self, ca, in_flight):
        return twinr.Session(**PROFILE, roots=Path(ca).read_bytes(), allow_private_addresses=True)

    async def async_get(self, session, url):
        response = await session.get(url)
        return response.status, len(response.content)

    def peet(self):
        return twinr.blocking.Session(**PROFILE).get("https://tls.peet.ws/api/all").text

    def page(self, url):
        response = twinr.blocking.Session(**PROFILE, timeout=30, proxy=harness.PROXY).get(url)
        return response.status, response.url, response.headers, response.content


if __name__ == "__main__":
    harness.main(Client())
