"""wreq-python through its blocking Client and its asyncio Client."""

from datetime import timedelta
from pathlib import Path

import wreq
import wreq.blocking
from wreq import Emulation, Platform, Profile

import harness

EMULATION = Emulation(profile=Profile.Chrome154, platform={"linux": Platform.Linux, "macos": Platform.MacOS}[harness.OS])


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

    def page(self, url):
        proxies = [wreq.Proxy.all(harness.PROXY)] if harness.PROXY else []
        client = wreq.blocking.Client(emulation=EMULATION, redirect=wreq.redirect.Policy.limited(20),
                                      timeout=timedelta(seconds=30), proxies=proxies)
        response = client.get(url)
        headers = [(bytes(name).decode("latin-1"), bytes(value).decode("latin-1")) for name, value in response.headers]
        return response.status.as_int(), str(response.url), headers, response.bytes()


if __name__ == "__main__":
    harness.main(Client())
