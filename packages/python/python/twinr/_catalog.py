"""The browsers and operating systems twinr bundles, written by build.rs from profiles/."""

from typing import Literal

Browser = Literal["chrome", "firefox", "safari"]
Os = Literal["linux", "macos", "windows"]
