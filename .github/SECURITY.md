# Security policy

## Reporting a vulnerability

Report privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Please don't open a public issue.

We reply within 3 working days and keep you updated until it is fixed. With your permission, we credit you in the release notes.

## What counts

- twinr accepting a certificate it should reject, or skipping hostname verification.
- A TLS or HTTP/2 parsing bug a server can use to crash twinr or read memory it shouldn't.
- Cookies, clearance tokens or credentials sent to a host they don't belong to.
- Leaks of a user's real IP address or DNS queries around a configured proxy.

A site that detects twinr is not a vulnerability. Send that as a [detection report](https://github.com/stophydotdev/twinr/issues/new?template=detection_report.yml).

## Supported versions

Only the latest release gets fixes. Run the latest version.
