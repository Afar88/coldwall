"""Verify detached PyPI publish attestations against a local publisher policy."""

from importlib.resources import files
from urllib.parse import quote
from urllib.request import urlopen

from pypi_attestations import AttestationType, Distribution, GitHubPublisher, Provenance

SDK = "RaoFoundation/subtensor"
TRUST = {
    "bittensor": (SDK, {"release-train.yml", "watch-mainnet-release.yml"}),
    "bittensor-core": (SDK, {"release-train.yml", "watch-mainnet-release.yml"}),
    "bittensor-cli": ("RaoFoundation/btcli", {"release.yml"}),
    "bittensor-wallet": ("RaoFoundation/btwallet", {"release.yml"}),
}
MAX_BUNDLE = 512 * 1024
SDK_NAME = "bittensor-11.3.16-py3-none-any.whl"
SDK_DIGEST = "ffe1c4a16a50b1b1621228801eb555c729af4428146b4803b9b85197e8ab43ac"


def fetch_bundle(name: str, version: str, filename: str) -> bytes:
    if name not in TRUST:
        raise ValueError("no pinned publisher")
    path = "/".join(quote(part, safe="") for part in (name, version, filename))
    with urlopen(f"https://pypi.org/integrity/{path}/provenance", timeout=8) as response:
        return response.read(MAX_BUNDLE + 1)


def verify_bundle(
    name: str, filename: str, digest: str, data: bytes, *, offline: bool = True
) -> str:
    if len(data) > MAX_BUNDLE:
        raise ValueError("provenance exceeds limit")
    repo, workflows = TRUST[name]
    dist = Distribution(name=filename, digest=digest)
    provenance = Provenance.model_validate_json(data)
    for bundle in provenance.attestation_bundles:
        publisher = bundle.publisher
        if (
            isinstance(publisher, GitHubPublisher)
            and publisher.repository == repo
            and publisher.workflow in workflows
        ):
            identity = GitHubPublisher(repository=repo, workflow=publisher.workflow)
            for attestation in bundle.attestations:
                predicate, _ = attestation.verify(identity, dist, offline=offline)
                if predicate == AttestationType.PYPI_PUBLISH_V1.value:
                    return f"{repo}/.github/workflows/{publisher.workflow}"
    raise ValueError("no trusted PyPI publish attestation")


def sdk_receipt() -> dict:
    """Check the public receipt only, not a locally installed SDK."""
    data = files("coldwall").joinpath("data/sdk-provenance.json").read_bytes()
    return {
        "filename": SDK_NAME,
        "sha256": SDK_DIGEST,
        "publisher": verify_bundle("bittensor", SDK_NAME, SDK_DIGEST, data),
    }
