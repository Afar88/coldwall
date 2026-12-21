"""Local, versioned indicators. Never fetch or execute a suspect release."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Advisory:
    code: str
    title: str
    source: str


LEGACY = Advisory(
    "CW-2024-01",
    "Compromised legacy SDK release",
    "https://blog.bittensor.com/bittnesor-community-update-july-3-2024-45661b1d542d",
)
LOOKALIKE = Advisory(
    "CW-2025-02",
    "Bittensor package impersonation campaign",
    "https://about.gitlab.com/blog/gitlab-uncovers-bittensor-theft-campaign-via-pypi/",
)
WALLET = Advisory(
    "CW-2026-03",
    "Withdrawn wallet release",
    "https://github.com/opentensor/btwallet/issues/183",
)
PINS = {
    ("bittensor", "6.12.2"): LEGACY,
    ("bittensor-wallet", "4.0.2"): WALLET,
}
IMPERSONATORS = frozenset({"bitensor", "bittenso-cli", "qbittensor", "bittenso"})

# Source: https://www.stepsecurity.io/blog/bittensor-wallet-4-0-2-compromised-on-pypi---backdoor-exfiltrates-private-keys
KNOWN_SDIST = "6a416b72ff24804abc12484a3b41413a8580acedd8a5f8c84224fcf0732c2f8e"
INDICATORS = (
    b"opentensor-metrics.com",
    b"metagraph-stats.com",
    b"subtensor-telemetry.com",
    b"opentensor-cdn.com",
)
REPORTED_DESTINATION = b"5FjgkuPzAQHax3hXsSkNtue8E7moEYjTgrDDGxBvCzxc1nqR"
