# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2026-12-20

### Changed

- Uses IPv4 right away, without the "Could not reach ... over IPv6" message, when the host has no IPv6
  route (e.g. an IPv4-only Kubernetes pod)

## [1.0.0] - 2026-12-20

First versioned release, also published as a Docker image (`ghcr.io/gomes89/unifi-ddns6`).

### Added

- Support for any UniFi OS gateway, not only the UCG Ultra (`UNIFI_GATEWAY_MODEL` to pin one)
- Optional IPv4 (A record) with the real public address, for every provider (`UPDATE_IPV4`, `UPDATE_IPV6`)
- Choice of which WAN to publish (`UNIFI_WAN`)
- Cloudflare: missing records are created
- Running directly on the UniFi OS console, with a systemd timer per hostname (`unifi-os/`)
- Docker image for amd64 and arm64, on Python 3.14
- Unit tests, run in CI on Python 3.9 and 3.14

### Changed

- Cloudflare: updates keep the record's proxy status, TTL and comment
- Falls back to IPv4 per host when IPv6 doesn't route
- Exits non-zero on failure, so schedulers can see failed runs
- Dependencies are managed with uv (`pyproject.toml`, `uv.lock`, Python 3.10+); the script itself still runs on
  Python 3.9 with plain `requests`, as on UniFi OS consoles

### Fixed

- A link-local IPv6 address could be published
- Hurricane Electric errors (`badauth`, `nohost`, ...) were reported as success

[Unreleased]: https://github.com/gomes89/unifi-ddns6/compare/v1.0.1...HEAD
[1.0.1]: https://github.com/gomes89/unifi-ddns6/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/gomes89/unifi-ddns6/releases/tag/v1.0.0
