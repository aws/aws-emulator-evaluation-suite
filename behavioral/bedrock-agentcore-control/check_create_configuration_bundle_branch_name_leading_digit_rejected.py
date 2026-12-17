"""create-configuration-bundle-branch-name-leading-digit-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-configuration-bundle-branch-name-leading-digit-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_COMPONENT = "branchProbe"
_PATTERN = "[a-zA-Z][a-zA-Z0-9_/-]{0,127}"


def _bundle_name(ctx) -> str:
    """A unique bundle name in the bundle grammar, which admits letters, digits and underscores."""
    return ctx.unique_name("sim2real_branchgrammar_").replace("-", "_")[:90]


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
    raise AssertionError(f"expected the create to be refused, but it returned {result!r}")


def _bundles_named(control, name) -> list:
    pages = control.get_paginator("list_configuration_bundles").paginate()
    return [b["bundleId"] for page in pages for b in page["bundles"] if b["bundleName"] == name]


def _listed_once(control, name, bundle_id, budget_s: float = 60.0) -> list:
    """The bundles listed under ``name`` once ``bundle_id`` appears there; the listing may lag."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = _bundles_named(control, name)
        if bundle_id in listed:
            return listed
        if time.monotonic() > deadline:
            raise AssertionError(f"the created bundle was not listed under its name in {budget_s}s")
        time.sleep(2)


def _delete_named(control, name) -> None:
    for bundle_id in _bundles_named(control, name):
        _teardown(
            lambda b=bundle_id: control.delete_configuration_bundle(bundleId=b),
            "ResourceNotFoundException",
        )()


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateConfigurationBundle refuses a branchName that starts with a digit with ValidationException
    and creates nothing; the same name starting with a letter creates the bundle on that branch.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_CreateConfigurationBundle.html
    """
    control = ctx.client("bedrock-agentcore-control")
    name = _bundle_name(ctx)
    request = {
        "bundleName": name,
        "components": {_COMPONENT: {"configuration": {"enabled": True}}},
        "commitMessage": "initial",
        "tags": {"sim2real": CHECK},
    }

    # A wrongly accepted create returns no id to the check, so it is found by name.
    ctx.on_cleanup(lambda: _delete_named(control, name))
    code, message = _refusal(
        lambda: control.create_configuration_bundle(branchName="7release/candidate", **request)
    )
    expected = (
        "1 validation error detected: Value at 'branchName' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {_PATTERN}"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a branchName starting with a digit gave {(code, message)!r}, "
        f"expected {('ValidationException', expected)!r}"
    )

    created = control.create_configuration_bundle(branchName="r7elease/candidate", **request)
    bundle_id = created["bundleId"]
    ctx.on_cleanup(
        _teardown(
            lambda: control.delete_configuration_bundle(bundleId=bundle_id),
            "ResourceNotFoundException",
        )
    )

    on_branch = control.get_configuration_bundle(bundleId=bundle_id, branchName="r7elease/candidate")
    assert on_branch["versionId"] == created["versionId"], (
        f"the branch read returned version {on_branch['versionId']!r}, "
        f"expected the created version {created['versionId']!r}"
    )
    branch = on_branch["lineageMetadata"].get("branchName")
    assert branch == "r7elease/candidate", (
        f"the created version sits on branch {branch!r}, expected 'r7elease/candidate'"
    )
    # Once the listing shows the legal create, a bundle the refused create left would share its name.
    listed = _listed_once(control, name, bundle_id)
    assert listed == [bundle_id], (
        f"{len(listed)} bundle(s) are listed under the name, expected only the legal create; "
        "the refused create must leave none"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
