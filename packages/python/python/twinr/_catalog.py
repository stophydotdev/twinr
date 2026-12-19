"""The browsers and operating systems twinr bundles, written by build.rs."""

from typing import Literal

Browser = Literal["brave", "chrome", "edge", "firefox", "opera", "safari"]
Os = Literal["linux", "macos", "windows"]
