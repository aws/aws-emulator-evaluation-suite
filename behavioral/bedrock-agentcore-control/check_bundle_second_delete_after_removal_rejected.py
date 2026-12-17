"""bundle-second-delete-after-removal-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bundle-second-delete-after-removal-rejected"
GROUP = "lifecycle"
SERVICES = ["bedrock-agentcore-control"]

_GONE = ("ResourceNotFoundException", "Configuration bundle not found")


def _bundle_safe(ctx, stem: str) -> str:
    """A unique bundle name; bundle names allow letters, digits and underscores only."""
    return ctx.unique_name(stem).replace("-", "_")


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the error ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await_gone(acc, bundle_id: str, budget_s: float) -> tuple[str, str, int]:
    """Poll GetConfigurationBundle until it is refused; deletion completes asynchronously."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            acc.get_configuration_bundle(bundleId=bundle_id)
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted bundle was still readable after {budget_s:.0f} s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a bundle that existed and is now gone is refused as not found with HTTP 404, not
    accepted again, and the removal leaves a sibling bundle's content intact.
    """
    acc = ctx.client("bedrock-agentcore-control")

    doomed = acc.create_configuration_bundle(
        bundleName=_bundle_safe(ctx, "sim2real-del-"),
        components={"limits": {"configuration": {"maxTurns": 4}}},
        tags={"sim2real": CHECK},
    )
    doomed_id = doomed["bundleId"]
    ctx.on_cleanup(_teardown(
        lambda: acc.delete_configuration_bundle(bundleId=doomed_id), "ResourceNotFoundException"))

    sibling = acc.create_configuration_bundle(
        bundleName=_bundle_safe(ctx, "sim2real-sib-"),
        components={"limits": {"configuration": {"maxTurns": 9}}},
        tags={"sim2real": CHECK},
    )
    sibling_id = sibling["bundleId"]
    ctx.on_cleanup(_teardown(
        lambda: acc.delete_configuration_bundle(bundleId=sibling_id), "ResourceNotFoundException"))

    first = acc.delete_configuration_bundle(bundleId=doomed_id)
    assert first["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"the first delete answered HTTP {first['ResponseMetadata']['HTTPStatusCode']!r}, not 202"
    )
    assert first["bundleId"] == doomed_id, f"the first delete echoed bundleId {first['bundleId']!r}"

    code, message, status = _await_gone(acc, doomed_id, min(120.0, ctx.time_left() / 3))
    assert (code, message, status) == (*_GONE, 404), (
        f"reading the deleted bundle gave {code!r} {message!r} HTTP {status!r}"
    )

    code, message, status = _refusal(lambda: acc.delete_configuration_bundle(bundleId=doomed_id))
    assert (code, message) == _GONE, f"a second delete of the removed bundle gave {code!r} {message!r}"
    assert status == 404, f"the second delete answered HTTP {status!r}, not 404"

    code, message, status = _refusal(lambda: acc.get_configuration_bundle(bundleId=doomed_id))
    assert (code, message, status) == (*_GONE, 404), (
        f"after the second delete the bundle read gave {code!r} {message!r} HTTP {status!r}"
    )

    kept = acc.get_configuration_bundle(bundleId=sibling_id)
    assert kept["components"]["limits"]["configuration"] == {"maxTurns": 9}, (
        f"the sibling bundle now holds {kept['components']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
