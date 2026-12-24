# Running on a server

## Any server

There is nothing to install besides the package. It brings its own TLS, its own HTTP/2 and Chrome's list of trusted certificates, so it behaves the same on every machine.

| | Ready to use on |
|---|---|
| Python | Linux and macOS, x64 and arm64 |
| Node.js | Linux and macOS, x64 and arm64, and Windows x64 |

Linux means glibc 2.28 or later, or musl, so Alpine works too. The Python package does not run on Windows. Use WSL there.

## Docker

A small image is enough:

```dockerfile
FROM python:3.13-slim
RUN pip install twinr
COPY main.py .
CMD ["python", "main.py"]
```

```dockerfile
FROM node:24-slim
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY main.mjs .
CMD ["node", "main.mjs"]
```

## Certificates

twinr does not read the certificates installed on the machine. If your company's proxy opens TLS connections, or your test server signs its own, every request fails with a `Tls` error. Give the session the certificates to trust, in place of Chrome's:

```python
from pathlib import Path

session = Session(browser="chrome", os="linux", roots=Path("company.pem").read_bytes())
```

```js
import { readFile } from "node:fs/promises";

const trusting = new Session({ browser: "chrome", os: "linux", ca: await readFile("company.pem") });
```

In Rust, use `.roots(Roots::Pem(bytes))`. `Roots::System` reads `SSL_CERT_FILE` and `SSL_CERT_DIR`.

A proxy that opens TLS connections makes its own to the site, so the site sees the proxy's fingerprint and not the browser's.

## Forking, in Python

gunicorn with `--preload`, and `multiprocessing` with the `fork` start method, copy a running process. A session does not survive that: in the copy it raises `RuntimeError`. Make sessions after the fork:

```python
import multiprocessing

def work(url):
    with Session(browser="chrome", os="linux") as session:
        print(session.get(url).status)

if __name__ == "__main__":
    process = multiprocessing.get_context("fork").Process(target=work, args=["https://quotes.toscrape.com"])
    process.start()
    process.join()
```

A Rust program that forks after it made a session must call `twinr::warm()` before the fork.

## Building from source

Rust always builds twinr's own BoringSSL. It needs a C++ compiler and libclang, and no CMake. On Debian or Ubuntu:

```bash
apt-get install -y g++ libclang-dev
```

To build BoringSSL once and use it again, set `BORING_BSSL_INSTALL_DIR` to a folder for the first build. Then set `BORING_BSSL_PATH` to that folder for the others.

Its names all have a prefix, so one program can hold twinr next to `boring` or `wreq`.
