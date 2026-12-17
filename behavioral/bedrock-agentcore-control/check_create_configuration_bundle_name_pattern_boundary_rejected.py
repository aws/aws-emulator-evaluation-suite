"""create-configuration-bundle-name-pattern-boundary-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-configuration-bundle-name-pattern-boundary-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

BUNDLE_ID_SHAPE = r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}"

NAME_PATTERN_MESSAGE = (
    "1 validation error detected: Value at 'bundleName' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: [a-zA-Z][a-zA-Z0-9_]{0,99}"
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A 100-character bundleName with underscores is accepted; 101 characters or a hyphen is refused.

    Neither refused name ever appears among the account's configuration bundles.
    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_CreateConfigurationBundle.html
    """
    client = ctx.client("bedrock-agentcore-control")
    components = {"limitProbe": {"configuration": {"mode": "boundary"}}}

    at_limit = _padded(ctx.unique_name("sim2real_cbn_"), 100)
    created = client.create_configuration_bundle(
        bundleName=at_limit, components=components, tags={"sim2real": CHECK}
    )
    control_id = created["bundleId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_configuration_bundle(bundleId=control_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(BUNDLE_ID_SHAPE, control_id), (
        f"bundleId {control_id!r} is outside the id pattern"
    )
    got = client.get_configuration_bundle(bundleId=control_id)
    assert got["bundleName"] == at_limit, (
        f"expected the 100-character name back from Get, got {len(got['bundleName'])} chars "
        f"{got['bundleName']!r}"
    )

    too_long = _padded(ctx.unique_name("sim2real_cbn_"), 101)
    hyphenated = ctx.unique_name("sim2real-cbn-")
    for refused in (too_long, hyphenated):
        code, message = _refusal(
            ctx, client,
            lambda name=refused: client.create_configuration_bundle(
                bundleName=name, components=components, tags={"sim2real": CHECK}
            ),
        )
        assert (code, message) == ("ValidationException", NAME_PATTERN_MESSAGE), (
            f"expected ValidationException {NAME_PATTERN_MESSAGE!r} for a {len(refused)}-character "
            f"name {refused!r}, got {code!r} {message!r}"
        )

    names = _poll_names_until(client, lambda seen: at_limit in seen)
    assert at_limit in names, "the accepted 100-character bundle never appeared in the listing"
    leaked = sorted(n for n in (too_long, hyphenated) if n in names)
    assert not leaked, f"a refused CreateConfigurationBundle still left a bundle behind: {leaked!r}"


def _padded(seed: str, length: int) -> str:
    """seed extended with a filler of letters and underscores to exactly length characters."""
    filler = "_pad" * length
    return (seed + filler)[:length]


def _refusal(ctx, client, call):
    """(code, message) of a refused create; an accepted one is deleted later and fails the check."""
    try:
        resp = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    stray = resp["bundleId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_configuration_bundle(bundleId=stray),
                             "ResourceNotFoundException"))
    raise AssertionError(f"expected the create to be refused, but it returned bundle {stray!r}")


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
