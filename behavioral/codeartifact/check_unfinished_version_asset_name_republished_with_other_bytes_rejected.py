"""unfinished-version-asset-name-republished-with-other-bytes-rejected."""
from __future__ import annotations

import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unfinished-version-asset-name-republished-with-other-bytes-rejected"
GROUP = "assets"
SERVICES = ["codeartifact"]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _publish(ca, coords, name, body, **extra):
    return ca.publish_package_version(
        assetContent=body, assetName=name, assetSHA256=hashlib.sha256(body).hexdigest(),
        **coords, **extra)


def _listed(ca, coords) -> dict:
    """Asset name -> (size, SHA-256) for every asset the version lists."""
    held = {}
    token = None
    while True:
        extra = {"nextToken": token} if token else {}
        page = ca.list_package_version_assets(**coords, **extra)
        for a in page["assets"]:
            held[a["name"]] = (a["size"], a["hashes"]["SHA-256"])
        token = page.get("nextToken")
        if not token:
            return held


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An unfinished version refuses an asset name it already holds when the bytes differ
    (ConflictException) and keeps the first bytes, while the identical bytes are accepted again.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/publishing-using-generic-packages.html
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-rb-").lower()
    repository = ctx.unique_name("sim2real-rb-repo-")
    package = ctx.unique_name("bundle-")
    coords = dict(domain=domain, repository=repository, format="generic",
                  namespace="sim2real", package=package, packageVersion="1.2.3")

    ca.create_domain(domain=domain, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain),
                             "ResourceNotFoundException"))
    ca.create_repository(domain=domain, repository=repository,
                         tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: ca.delete_repository(domain=domain, repository=repository),
        "ResourceNotFoundException"))

    kept = b"bytes written first\n"
    other = b"different bytes under the same name\n"
    first = _publish(ca, coords, "payload.bin", kept, unfinished=True)
    assert first["status"] == "Unfinished", f"the first publish left {first['status']!r}"
    revision = first["versionRevision"]
    assert isinstance(revision, str) and re.fullmatch(r"\S{1,50}", revision), (
        f"the first publish returned versionRevision {revision!r}; expected 1-50 non-space characters"
    )

    got = _refusal(lambda: _publish(ca, coords, "payload.bin", other, unfinished=True))
    expected = (
        "ConflictException",
        f"Asset 'payload.bin' already exists for generic package 'sim2real/{package}/1.2.3'",
    )
    assert got == expected, f"republishing the name with other bytes gave {got!r}, expected {expected!r}"

    held = _listed(ca, coords)
    want = {"payload.bin": (len(kept), hashlib.sha256(kept).hexdigest())}
    assert held == want, f"after the refusal the version lists {held!r}, expected {want!r}"
    served = ca.get_package_version_asset(asset="payload.bin", **coords)
    body = served["asset"].read()
    assert body == kept, f"the asset serves {body!r} after the refusal, expected {kept!r}"

    # The identical bytes under the same name are accepted and change nothing.
    again = _publish(ca, coords, "payload.bin", kept, unfinished=True)
    assert again["status"] == "Unfinished", f"the identical republish left {again['status']!r}"
    assert again["versionRevision"] == revision, (
        f"the identical republish moved the revision from {revision!r} to "
        f"{again['versionRevision']!r}"
    )

    # The refused bytes are accepted under a name the version does not hold yet.
    closing = _publish(ca, coords, "payload-2.bin", other)
    assert closing["status"] == "Published", f"the closing publish left {closing['status']!r}"
    final = _listed(ca, coords)
    want["payload-2.bin"] = (len(other), hashlib.sha256(other).hexdigest())
    assert final == want, f"the finished version lists {final!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
