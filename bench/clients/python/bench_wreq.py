"""wreq-python through its blocking Client and its asyncio Client."""

from pathlib import Path

import wreq
import wreq.blocking
from wreq import Emulation, Platform, Profile

import harness

EMULATION = Emulation(profile=Profile.Chrome154, platform=Platform.Linux)


class Client:
    def blocking_session(self, ca):
        return wreq.blocking.Client(emulation=EMULATION, tls_verify=Path(ca))

    def blocking_get(self, session, url):
        response = session.get(url)
        return response.status.as_int(), len(response.bytes())

    def async_session(self, ca, in_flight):
        return wreq.Client(emulation=EMULATION, tls_verify=Path(ca))

    async def async_get(self, session, url):
        response = await session.get(url)
        return response.status.as_int(), len(await response.bytes())

    def peet(self):
        return wreq.blocking.Client(emulation=EMULATION).get("https://tls.peet.ws/api/all").text()


if __name__ == "__main__":
    harness.main(Client())
