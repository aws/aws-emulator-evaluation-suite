"""create-component-version-repeated-client-token-replays-first-result."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-component-version-repeated-client-token-replays-first-result"
GROUP = "idempotency"
SERVICES = ["greengrassv2"]

_VERSION = "1.0.0"


def _recipe(name: str) -> bytes:
    """A minimal Linux recipe for ``name`` at the fixed version."""
    doc = {
        "RecipeFormatVersion": "2020-01-25",
        "ComponentName": name,
        "ComponentVersion": _VERSION,
        "ComponentDescription": "idempotent publish probe",
        "ComponentPublisher": "sim2real",
        "Manifests": [{"Platform": {"os": "linux"}, "Lifecycle": {"run": "echo ready"}}],
    }
    return json.dumps(doc, sort_keys=True).encode("utf-8")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _settle(read, ok, label: str, cap_s: float):
    """Poll ``read()`` every 2 s until ``ok(value)``; raise naming the last value."""
    end = time.monotonic() + cap_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"{label} not reached in {cap_s:.0f}s; last {value!r}")
        time.sleep(2)


def _body(resp: dict) -> dict:
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateComponentVersion resent with the same clientToken returns the first response and
    publishes no second version, while the same recipe under a new token is refused as a
    ConflictException, so the replay comes from the token and not from a lenient create.

    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_CreateComponentVersion.html
    """
    gg = ctx.client("greengrassv2")
    name = ctx.unique_name("sim2real-ggv2-idem-")
    token = ctx.unique_name("sim2real-tok-")
    recipe = _recipe(name)
    labels = {"sim2real": name}

    first = gg.create_component_version(inlineRecipe=recipe, clientToken=token, tags=labels)
    arn = first["arn"]
    ctx.on_cleanup(_teardown(lambda a=arn: gg.delete_component(arn=a),
                             "ResourceNotFoundException"))
    pattern = (rf"arn:[^:]+:greengrass:{re.escape(ctx.region)}:{ctx.account}:components:"
               rf"{re.escape(name)}:versions:{re.escape(_VERSION)}")
    assert re.fullmatch(pattern, arn), f"component version ARN {arn!r} is not of the form {pattern!r}"
    assert first["status"]["componentState"] == "REQUESTED", (
        f"a new component version starts REQUESTED, got {first['status']!r}"
    )

    described = _settle(lambda: gg.describe_component(arn=arn),
                        lambda d: d["status"]["componentState"] == "DEPLOYABLE",
                        "component DEPLOYABLE", 120)
    assert described["creationTimestamp"] == first["creationTimestamp"], (
        f"DescribeComponent creationTimestamp {described['creationTimestamp']!r} differs from "
        f"the create's {first['creationTimestamp']!r}"
    )

    replay = gg.create_component_version(inlineRecipe=recipe, clientToken=token, tags=labels)
    assert _body(replay) == _body(first), (
        f"the same clientToken returned {_body(replay)!r}, the first call returned {_body(first)!r}"
    )

    after = gg.describe_component(arn=arn)
    assert after["creationTimestamp"] == first["creationTimestamp"], (
        f"the replay re-created the version: creationTimestamp {after['creationTimestamp']!r}, "
        f"first {first['creationTimestamp']!r}"
    )
    versions = [v["componentVersion"] for page in
                gg.get_paginator("list_component_versions").paginate(arn=arn)
                for v in page["componentVersions"]]
    assert versions == [_VERSION], f"ListComponentVersions after the replay lists {versions!r}"

    other = ctx.unique_name("sim2real-tok-")
    got = _refusal(lambda: gg.create_component_version(inlineRecipe=recipe, clientToken=other,
                                                      tags=labels))
    want = ("ConflictException",
            f"Component [{name} : {_VERSION}] for account [{ctx.account}] already exists "
            f"and can't be created again with tags.")
    assert got == want, f"the same recipe under a new clientToken gave {got!r}, expected {want!r}"

    final = gg.describe_component(arn=arn)
    assert final["creationTimestamp"] == first["creationTimestamp"], (
        f"the refused create changed the version: {final['creationTimestamp']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
