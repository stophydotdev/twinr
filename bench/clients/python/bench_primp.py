"""primp through its blocking Client and its AsyncClient."""

import primp

import harness

PROFILE = {"impersonate": "chrome_158", "impersonate_os": "linux"}


class Client:
    def blocking_session(self, ca):
        return primp.Client(**PROFILE, ca_cert_file=ca)

    def blocking_get(self, session, url):
        response = session.get(url)
        return response.status_code, len(response.content)

    def async_session(self, ca, in_flight):
        return primp.AsyncClient(**PROFILE, ca_cert_file=ca)

    async def async_get(self, session, url):
        response = await session.get(url)
        return response.status_code, len(response.content)

    def peet(self):
        return primp.Client(**PROFILE).get("https://tls.peet.ws/api/all").text


if __name__ == "__main__":
    harness.main(Client())
