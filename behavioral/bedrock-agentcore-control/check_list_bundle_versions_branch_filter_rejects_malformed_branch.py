"""list-bundle-versions-branch-filter-rejects-malformed-branch."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-bundle-versions-branch-filter-rejects-malformed-branch"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_SIDE_BRANCH = "sim2real-side"
# Output patterns from the service model for a bundle id and a version id (a lowercase UUID).
_BUNDLE_ID_SHAPE = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")
_VERSION_ID_SHAPE = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A versions filter whose branchName starts with a digit is refused with a 400 ValidationException,
    while the well-formed branch filter on the same bundle returns exactly that branch's version.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_ListConfigurationBundleVersions.html
    """
    control = ctx.client("bedrock-agentcore-control")
    bundle_name = "".join(ch for ch in ctx.unique_name("sim2realBranchFilter") if ch.isalnum())

    created = control.create_configuration_bundle(
        bundleName=bundle_name,
        components={"filterComponent": {"configuration": {"mode": "base"}}},
        commitMessage="base version on the default branch",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    base_version = created["versionId"]
    ctx.on_cleanup(_teardown(lambda: control.delete_configuration_bundle(bundleId=bundle_id),
                             "ResourceNotFoundException"))
    assert _BUNDLE_ID_SHAPE.fullmatch(bundle_id), (
        f"created bundleId ({len(bundle_id)} chars) does not match the modeled id pattern"
    )
    assert _VERSION_ID_SHAPE.fullmatch(base_version), f"base versionId {base_version!r} is malformed"

    side = control.update_configuration_bundle(
        bundleId=bundle_id,
        components={"filterComponent": {"configuration": {"mode": "side"}}},
        commitMessage="side branch version",
        parentVersionIds=[base_version],
        branchName=_SIDE_BRANCH,
    )
    side_version = side["versionId"]
    assert _VERSION_ID_SHAPE.fullmatch(side_version), f"side versionId {side_version!r} is malformed"
    assert side["bundleId"] == bundle_id, "update answered for a different bundle than it was sent"

    # Positive control: the legal branch name filters down to the side branch's one version.
    on_side = _poll_versions(control, bundle_id, {"branchName": _SIDE_BRANCH}, {side_version})
    assert on_side == {side_version}, (
        f"branch filter {_SIDE_BRANCH!r} returned {sorted(on_side)!r}, expected only the side version"
    )

    malformed = "9" + _SIDE_BRANCH
    code, status, message = _refusal(
        lambda: control.list_configuration_bundle_versions(
            bundleId=bundle_id, filter={"branchName": malformed}
        )
    )
    expected = (
        "1 validation error detected: Value at 'filter.branchName' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [a-zA-Z][a-zA-Z0-9_/-]{0,127}"
    )
    assert (code, status) == ("ValidationException", 400), (
        f"malformed branch filter answered {code!r} with HTTP {status!r}, expected ValidationException 400"
    )
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    # The refusal leaves the bundle's history intact: the unfiltered listing still holds both versions.
    everything = _poll_versions(control, bundle_id, None, {base_version, side_version})
    assert everything == {base_version, side_version}, (
        f"unfiltered listing returned {sorted(everything)!r}, expected the base and side versions"
    )


def _list_versions(control, bundle_id, version_filter):
    kwargs = {"bundleId": bundle_id, "maxResults": 100}
    if version_filter is not None:
        kwargs["filter"] = version_filter
    found = set()
    while True:
        page = control.list_configuration_bundle_versions(**kwargs)
        found.update(v["versionId"] for v in page["versions"])
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token


def _poll_versions(control, bundle_id, version_filter, want, timeout_s=60.0):
    """Read the version ids until they equal ``want``; raise with the last read on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        got = _list_versions(control, bundle_id, version_filter)
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"versions for filter {version_filter!r} stayed {sorted(got)!r}, "
                                 f"expected {sorted(want)!r}")
        time.sleep(2)


def _refusal(fn):
    """(code, HTTP status, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
