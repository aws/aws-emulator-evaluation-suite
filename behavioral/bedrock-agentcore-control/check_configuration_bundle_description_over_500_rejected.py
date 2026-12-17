"""configuration-bundle-description-over-500-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-bundle-description-over-500-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

BUNDLE_ID_SHAPE = r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}"
VERSION_ID_SHAPE = r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"

LENGTH_MESSAGE = (
    "1 validation error detected: Value at 'description' failed to satisfy constraint: "
    "Member must have length less than or equal to 500"
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A 500-character description is stored whole; 501 is refused on create and on update.

    The refused create leaves no bundle and the refused update leaves the stored version unchanged.
    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_CreateConfigurationBundle.html
    """
    client = ctx.client("bedrock-agentcore-control")
    components = {"notesProbe": {"configuration": {"level": 1}}}
    at_limit = ("Five hundred characters of description. " * 13)[:500]
    over_limit = at_limit + "x"

    kept_name = _bundle_name(ctx)
    created = client.create_configuration_bundle(
        bundleName=kept_name, description=at_limit, components=components,
        tags={"sim2real": CHECK},
    )
    kept_id = created["bundleId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_configuration_bundle(bundleId=kept_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(BUNDLE_ID_SHAPE, kept_id), f"bundleId {kept_id!r} is outside the id pattern"
    assert re.fullmatch(VERSION_ID_SHAPE, created["versionId"]), (
        f"versionId {created['versionId']!r} is not a lowercase hex UUID"
    )
    stored = client.get_configuration_bundle(bundleId=kept_id)
    assert stored["description"] == at_limit, (
        f"expected the 500-character description stored whole, got {len(stored['description'])} "
        f"chars"
    )

    refused_name = _bundle_name(ctx)
    code, message = _refusal(
        ctx, client,
        lambda: client.create_configuration_bundle(
            bundleName=refused_name, description=over_limit, components=components,
            tags={"sim2real": CHECK},
        ),
    )
    assert (code, message) == ("ValidationException", LENGTH_MESSAGE), (
        f"expected ValidationException {LENGTH_MESSAGE!r} for a 501-character description on "
        f"create, got {code!r} {message!r}"
    )

    code, message = _refusal(
        ctx, client,
        lambda: client.update_configuration_bundle(
            bundleId=kept_id, description=over_limit, components=components,
            parentVersionIds=[created["versionId"]], commitMessage="longer description",
        ),
    )
    assert (code, message) == ("ValidationException", LENGTH_MESSAGE), (
        f"expected ValidationException {LENGTH_MESSAGE!r} for a 501-character description on "
        f"update, got {code!r} {message!r}"
    )

    after = client.get_configuration_bundle(bundleId=kept_id)
    assert after["versionId"] == created["versionId"], (
        f"the refused update still moved the bundle from version {created['versionId']!r} to "
        f"{after['versionId']!r}"
    )
    assert after["description"] == at_limit, (
        f"the refused update changed the stored description to {len(after['description'])} chars"
    )

    names = _poll_names_until(client, lambda seen: kept_name in seen)
    assert kept_name in names, "the accepted bundle never appeared in the listing"
    assert refused_name not in names, (
        f"the refused create still left a bundle named {refused_name!r} in the listing"
    )


def _bundle_name(ctx) -> str:
    return ctx.unique_name("sim2real_cbd_")


def _refusal(ctx, client, call):
    """(code, message) of a refused call; an accepted create is deleted later and fails the check."""
    try:
        resp = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    stray = resp["bundleId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_configuration_bundle(bundleId=stray),
                             "ResourceNotFoundException"))
    raise AssertionError(f"expected the call to be refused, but it returned version {resp['versionId']!r}")


def _list_names(client) -> set:
    names, token = set(), None
    while True:
        page = client.list_configuration_bundles(**({"nextToken": token} if token else {}))
        names.update(b["bundleName"] for b in page["bundles"])
        token = page.get("nextToken")
        if not token:
            return names


def _poll_names_until(client, done, timeout_s=60.0):
    deadline = time.monotonic() + timeout_s
    while True:
        names = _list_names(client)
        if done(names) or time.monotonic() >= deadline:
            return names
        time.sleep(2)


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
