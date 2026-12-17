"""update-configuration-bundle-stale-branch-parent-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-bundle-stale-branch-parent-rejected"
GROUP = "versioning"
SERVICES = ["bedrock-agentcore-control"]

_COMPONENT = "sim2realRetrySettings"
_BUNDLE_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$")
_VERSION_ID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")


def _bundle_name(ctx) -> str:
    raw = ctx.unique_name("sim2real_staleparent_")
    return "".join(c if c.isalnum() else "_" for c in raw)[:90]


def _limit(value: int) -> dict:
    return {_COMPONENT: {"configuration": {"maxAttempts": value}}}


def _version(value) -> str:
    """value, once it has the model's ConfigurationBundleVersion shape."""
    assert isinstance(value, str) and _VERSION_ID.match(value), (
        f"versionId is not a lowercase UUID ({len(str(value))} chars)"
    )
    return value


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the update to be refused, but it returned {result!r}")


def _drop_bundle(client, bundle_id):
    def undo() -> None:
        try:
            client.delete_configuration_bundle(bundleId=bundle_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _version_ids(client, bundle_id) -> set:
    ids, token = set(), None
    for _ in range(20):
        kwargs = {"bundleId": bundle_id, **({"nextToken": token} if token else {})}
        page = client.list_configuration_bundle_versions(**kwargs)
        ids |= {v["versionId"] for v in page["versions"]}
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ListConfigurationBundleVersions kept paging after 20 pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On a branch that already exists, an update whose first parent is not the branch's newest
    version is refused and mints nothing; the same update from the newest version succeeds.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_UpdateConfigurationBundle.html
    """
    client = ctx.client("bedrock-agentcore-control")
    created = client.create_configuration_bundle(
        bundleName=_bundle_name(ctx),
        components=_limit(1),
        commitMessage="first",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(_drop_bundle(client, bundle_id))
    assert _BUNDLE_ID.match(bundle_id), f"bundleId does not match the model pattern ({len(bundle_id)} chars)"
    first = _version(created["versionId"])

    second = _version(
        client.update_configuration_bundle(
            bundleId=bundle_id, components=_limit(2), parentVersionIds=[first], commitMessage="second"
        )["versionId"]
    )
    assert second != first, "the update returned the version it was made from"

    code, message = _refusal(
        lambda: client.update_configuration_bundle(
            bundleId=bundle_id,
            components=_limit(9),
            parentVersionIds=[first],
            branchName="mainline",
            commitMessage="from a stale parent",
        )
    )
    assert code == "ConflictException", f"stale-parent update answered {code!r}"
    prefix = "First parent must be latest version on branch 'mainline'. Expected: "
    suffix = f", got: {first}"
    assert message.startswith(prefix) and message.endswith(suffix), (
        f"stale-parent refusal message {message[:len(prefix)]!r}... does not open with {prefix!r} "
        "and close with the parent that was sent"
    )
    assert message[len(prefix):-len(suffix)] == second, "the refusal does not name the branch tip as expected"

    latest = client.get_configuration_bundle(bundleId=bundle_id)
    assert latest["versionId"] == second, "the refused update moved the mainline tip"
    tip_value = latest["components"][_COMPONENT]["configuration"]["maxAttempts"]
    assert tip_value == 2, f"mainline tip carries maxAttempts {tip_value!r}, expected 2"
    assert _version_ids(client, bundle_id) == {first, second}, "the refused update minted a version"

    third = _version(
        client.update_configuration_bundle(
            bundleId=bundle_id,
            components=_limit(9),
            parentVersionIds=[second],
            branchName="mainline",
            commitMessage="from the newest parent",
        )["versionId"]
    )
    after = client.get_configuration_bundle(bundleId=bundle_id)
    assert after["versionId"] == third, "the update from the newest parent did not become the tip"
    after_value = after["components"][_COMPONENT]["configuration"]["maxAttempts"]
    assert after_value == 9, f"tip carries maxAttempts {after_value!r}, expected 9"
    assert after["lineageMetadata"]["parentVersionIds"] == [second], "tip does not name its parent"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
