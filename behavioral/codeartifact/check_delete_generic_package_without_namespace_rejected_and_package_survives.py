"""delete-generic-package-without-namespace-rejected-and-package-survives."""
from __future__ import annotations

import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-generic-package-without-namespace-rejected-and-package-survives"
GROUP = "package-delete"
SERVICES = ["codeartifact"]

_NS = "harborline"
_PKG = "anchor"
_VERSION = "4.2.0"
_ASSET = "anchor.dat"
_BODY = b"anchor payload, generic format\n"


def _delete_ignoring_absent(call) -> None:
    """Run a teardown ``call``; an already absent resource is fine, any other error raises."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _error_of(call) -> tuple[str, str]:
    """The ``(code, message)`` a refused ``call`` raised; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """DeletePackage of a generic package that omits the namespace is refused as invalid and
    deletes nothing: the version still serves its bytes until the same delete names the namespace.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-dn-")
    repo = ctx.unique_name("sim2real-dn-repo-")
    label = [{"key": "sim2real", "value": CHECK}]

    ca.create_domain(domain=domain, tags=label)
    ctx.on_cleanup(lambda: _delete_ignoring_absent(lambda: ca.delete_domain(domain=domain)))
    ca.create_repository(domain=domain, repository=repo, tags=label)
    ctx.on_cleanup(lambda: _delete_ignoring_absent(
        lambda: ca.delete_repository(domain=domain, repository=repo)))

    where = {"domain": domain, "repository": repo, "format": "generic", "package": _PKG}
    published = ca.publish_package_version(
        **where, namespace=_NS, packageVersion=_VERSION, assetContent=_BODY, assetName=_ASSET,
        assetSHA256=hashlib.sha256(_BODY).hexdigest())
    revision = published["versionRevision"]
    assert isinstance(revision, str) and re.fullmatch(r"\S{1,50}", revision), (
        f"PublishPackageVersion returned the revision {revision!r}")
    assert published["status"] == "Published", f"the publish answered {published!r}"

    refused = _error_of(lambda: ca.delete_package(**where))
    expected = ("ValidationException", "'namespace' is required when 'format' is 'generic'.")
    assert refused == expected, f"DeletePackage without a namespace gave {refused!r}, not {expected!r}"

    kept = ca.describe_package_version(
        **where, namespace=_NS, packageVersion=_VERSION)["packageVersion"]
    assert (kept["status"], kept["revision"]) == ("Published", revision), (
        f"after the refused delete the version reads {kept!r}")
    served = ca.get_package_version_asset(
        **where, namespace=_NS, packageVersion=_VERSION, asset=_ASSET)
    assert served["packageVersionRevision"] == revision, (
        f"the asset is served from revision {served['packageVersionRevision']!r}, not {revision!r}")
    assert served["asset"].read() == _BODY, "after the refused delete the asset bytes changed"

    deleted = ca.delete_package(**where, namespace=_NS)["deletedPackage"]
    assert (deleted["format"], deleted["namespace"], deleted["package"]) == ("generic", _NS, _PKG), (
        f"DeletePackage naming the namespace reported {deleted!r}")
    gone = _error_of(lambda: ca.describe_package(**where, namespace=_NS))
    assert gone[0] == "ResourceNotFoundException", f"the deleted package still reads: {gone!r}"
    left = ca.list_packages(domain=domain, repository=repo)["packages"]
    assert left == [], f"the repository still lists {left!r} after the delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
