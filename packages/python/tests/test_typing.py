import typing

from mypy import api

import twinr

SNIPPET = """
from twinr import Session
from twinr.blocking import Session as BlockingSession
Session(browser={browser!r}, os="linux", version=159)
BlockingSession(browser="chrome", os={os!r})
"""

AGENT = """
from twinr import Session
Session(user_agent="Mozilla/5.0", user_agent_data={"mobile": False}, user_agent_hints={"sec-ch-ua-mobile": "?0"})
"""


def test_browser_and_os_are_the_literals_profiles_hold() -> None:
    assert "chrome" in typing.get_args(twinr.Browser)
    assert "linux" in typing.get_args(twinr.Os)


def test_a_type_checker_rejects_a_misspelt_browser_or_os() -> None:
    good = api.run(["--strict", "-c", SNIPPET.format(browser="chrome", os="linux")])
    assert good[2] == 0, good[0]
    bad = api.run(["--strict", "-c", SNIPPET.format(browser="chorme", os="linx")])
    errors = [line for line in bad[0].splitlines() if ": error: " in line]
    assert [line.split(":")[1] for line in errors] == ["4", "5"], bad[0]
    agent = api.run(["--strict", "-c", AGENT])
    assert agent[2] == 0, agent[0]
