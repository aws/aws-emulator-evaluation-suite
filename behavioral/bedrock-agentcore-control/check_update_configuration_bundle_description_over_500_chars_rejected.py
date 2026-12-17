"""update-configuration-bundle-description-over-500-chars-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-bundle-description-over-500-chars-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_COMPONENT = "limitProbe"
_LIMIT = 500


def _bundle_name(ctx) -> str:
    """A unique bundle name in the bundle grammar, which admits letters, digits and underscores."""
    return ctx.unique_name("sim2real_desclimit_").replace("-", "_")[:90]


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
    raise AssertionError(f"expected the update to be refused, but it returned {result!r}")


def _version_ids(control, bundle_id) -> set:
    pages = control.get_paginator("list_configuration_bundle_versions").paginate(bundleId=bundle_id)
    return {v["versionId"] for page in pages for v in page["versions"]}


def _versions_once_listing(ctx, control, bundle_id, wanted: str) -> set:
    """The bundle's listed version ids once ``wanted`` is among them; the listing may lag the write."""
    left = ctx.time_left()
    budget_s = 60.0 if left is None else max(5.0, min(60.0, left - 15.0))
    deadline = time.monotonic() + budget_s
    while True:
        listed = _version_ids(control, bundle_id)
        if wanted in listed:
            return listed
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted version was not listed within {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateConfigurationBundle refuses a 501-character description with ValidationException and mints
    no version, while a 500-character description is accepted and read back intact.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_UpdateConfigurationBundle.html
    """
    control = ctx.client("bedrock-agentcore-control")

    created = control.create_configuration_bundle(
        bundleName=_bundle_name(ctx),
        description="short description",
        components={_COMPONENT: {"configuration": {"step": "first"}}},
        commitMessage="first",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(
        _teardown(
            lambda: control.delete_configuration_bundle(bundleId=bundle_id),
            "ResourceNotFoundException",
        )
    )
    first = created["versionId"]

    too_long = "d" * (_LIMIT + 1)
    code, message = _refusal(
        lambda: control.update_configuration_bundle(
            bundleId=bundle_id,
            description=too_long,
            components={_COMPONENT: {"configuration": {"step": "refused"}}},
            parentVersionIds=[first],
            commitMessage="refused",
        )
    )
    expected = (
        "1 validation error detected: Value at 'description' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_LIMIT}"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a {_LIMIT + 1}-character description gave {(code, message)!r}, "
        f"expected {('ValidationException', expected)!r}"
    )

    unchanged = control.get_configuration_bundle(bundleId=bundle_id)
    assert unchanged["versionId"] == first, (
        f"after the refused update the latest version is {unchanged['versionId']!r}, "
        f"expected the first {first!r}"
    )
    assert unchanged["description"] == "short description", (
        f"the refused update changed the description to {unchanged.get('description')!r:.80}"
    )

    at_limit = "d" * _LIMIT
    accepted = control.update_configuration_bundle(
        bundleId=bundle_id,
        description=at_limit,
        components={_COMPONENT: {"configuration": {"step": "second"}}},
        parentVersionIds=[first],
        commitMessage="accepted",
    )["versionId"]

    latest = control.get_configuration_bundle(bundleId=bundle_id)
    assert latest["versionId"] == accepted, (
        f"after the {_LIMIT}-character update the latest version is {latest['versionId']!r}, "
        f"expected {accepted!r}"
    )
    assert latest["description"] == at_limit, (
        f"the {_LIMIT}-character description read back as {len(latest.get('description', ''))} "
        "characters or different text"
    )
    # A version minted by the refused update would be listed beside these two.
    listed = _versions_once_listing(ctx, control, bundle_id, accepted)
    assert listed == {first, accepted}, (
        f"after the accepted update the bundle lists {len(listed)} versions, "
        "expected exactly the first and the accepted one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
