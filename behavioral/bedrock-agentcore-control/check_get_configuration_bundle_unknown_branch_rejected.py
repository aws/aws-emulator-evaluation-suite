"""get-configuration-bundle-unknown-branch-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-configuration-bundle-unknown-branch-rejected"
GROUP = "versioning"
SERVICES = ["bedrock-agentcore-control"]

_COMPONENT = "branchLookup"
_OPENED = "feature/opened"
_NEVER = "feature/never"


def _bundle_name(ctx) -> str:
    """A unique bundle name in the bundle grammar, which admits letters, digits and underscores."""
    return ctx.unique_name("sim2real_nobranch_").replace("-", "_")[:90]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the read to be refused, but it returned {result!r}")


def _listed_branches(control, bundle_id) -> set:
    pages = control.get_paginator("list_configuration_bundle_versions").paginate(bundleId=bundle_id)
    return {v["lineageMetadata"].get("branchName") for page in pages for v in page["versions"]}


def _branches_showing(ctx, control, bundle_id, branch: str) -> set:
    """Branch names on the bundle's versions once ``branch`` is among them; listing can trail writes."""
    left = ctx.time_left()
    budget_s = 60.0 if left is None else max(5.0, min(60.0, left - 15.0))
    deadline = time.monotonic() + budget_s
    while True:
        seen = _listed_branches(control, bundle_id)
        if branch in seen:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"branch {branch!r} was not listed within {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetConfigurationBundle naming a well-formed branch the bundle never had is refused with
    ResourceNotFoundException instead of falling back to mainline; an opened branch reads back.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-get.html
    """
    control = ctx.client("bedrock-agentcore-control")

    created = control.create_configuration_bundle(
        bundleName=_bundle_name(ctx),
        components={_COMPONENT: {"configuration": {"mode": "base"}}},
        commitMessage="base",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(
        _teardown(
            lambda: control.delete_configuration_bundle(bundleId=bundle_id),
            "ResourceNotFoundException",
        )
    )
    base = created["versionId"]

    opened = control.update_configuration_bundle(
        bundleId=bundle_id,
        components={_COMPONENT: {"configuration": {"mode": "opened"}}},
        parentVersionIds=[base],
        branchName=_OPENED,
        commitMessage="open a branch",
    )["versionId"]

    control_read = control.get_configuration_bundle(bundleId=bundle_id, branchName=_OPENED)
    assert control_read["versionId"] == opened, (
        f"the opened branch read returned {control_read['versionId']!r}, expected {opened!r}"
    )

    code, message = _refusal(
        lambda: control.get_configuration_bundle(bundleId=bundle_id, branchName=_NEVER)
    )
    expected = "Configuration bundle branch not found"
    assert (code, message) == ("ResourceNotFoundException", expected), (
        f"a branch the bundle never had gave {(code, message)!r}, "
        f"expected {('ResourceNotFoundException', expected)!r}"
    )

    mainline = control.get_configuration_bundle(bundleId=bundle_id, branchName="mainline")
    assert mainline["versionId"] == base, (
        f"after the refused read mainline resolves to {mainline['versionId']!r} on branch "
        f"{mainline['lineageMetadata'].get('branchName')!r}, expected base {base!r} "
        f"(opened is {opened!r})"
    )
    branches = _branches_showing(ctx, control, bundle_id, _OPENED)
    assert branches == {"mainline", _OPENED}, (
        f"the bundle's versions sit on branches {sorted(map(str, branches))!r}, "
        f"expected only mainline and {_OPENED!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
