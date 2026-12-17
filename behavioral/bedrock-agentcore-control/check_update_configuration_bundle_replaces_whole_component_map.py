"""update-configuration-bundle-replaces-whole-component-map."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-bundle-replaces-whole-component-map"
GROUP = "versioning"
SERVICES = ["bedrock-agentcore-control"]

_BUNDLE_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")


def _bundle_label(ctx) -> str:
    """A unique bundle name; bundle names admit only letters, digits and underscores."""
    return "".join(c if c.isalnum() else "_" for c in ctx.unique_name("sim2real-repl-"))[:60]


def _drop_bundle(client, bundle_id: str) -> None:
    """Delete the bundle and wait, bounded, until a read reports it gone."""
    try:
        client.delete_configuration_bundle(bundleId=bundle_id)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 45
    while True:
        try:
            client.get_configuration_bundle(bundleId=bundle_id)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("configuration bundle still readable 45s after its delete")
        time.sleep(2)


def _configs(resp: dict) -> dict:
    return {key: comp["configuration"] for key, comp in resp["components"].items()}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateConfigurationBundle takes the complete component map: a component left out of the update
    is absent from the new version, keys are not merged, and the older version keeps every component.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-update.html
    """
    cb = ctx.client("bedrock-agentcore-control")
    name = _bundle_label(ctx)
    planner = {"max_steps": 6, "style": "terse"}
    retriever = {"top_k": 4}

    made = cb.create_configuration_bundle(
        bundleName=name,
        components={"planner": {"configuration": planner}, "retriever": {"configuration": retriever}},
        commitMessage="two components",
        tags={"sim2real": CHECK},
    )
    bundle_id = made["bundleId"]
    v1 = made["versionId"]
    ctx.on_cleanup(lambda bid=bundle_id: _drop_bundle(cb, bid))
    assert _BUNDLE_ID.fullmatch(bundle_id), f"bundleId of {len(bundle_id)} chars does not match the id pattern"

    v2 = cb.update_configuration_bundle(
        bundleId=bundle_id,
        components={"planner": {"configuration": {"max_steps": 9}}},
        parentVersionIds=[v1],
        commitMessage="planner only",
    )["versionId"]

    latest = cb.get_configuration_bundle(bundleId=bundle_id)
    assert latest["versionId"] == v2, "latest read does not point at the update's version"
    assert _configs(latest) == {"planner": {"max_steps": 9}}, (
        f"after an update naming only planner with only max_steps, latest components read {_configs(latest)!r}"
    )
    second = cb.get_configuration_bundle_version(bundleId=bundle_id, versionId=v2)
    assert _configs(second) == {"planner": {"max_steps": 9}}, (
        f"the second version read {_configs(second)!r}"
    )

    first = cb.get_configuration_bundle_version(bundleId=bundle_id, versionId=v1)
    assert _configs(first) == {"planner": planner, "retriever": retriever}, (
        f"the first version changed after the update and reads {_configs(first)!r}"
    )

    v3 = cb.update_configuration_bundle(
        bundleId=bundle_id,
        components={"planner": {"configuration": planner}, "retriever": {"configuration": {"top_k": 8}}},
        parentVersionIds=[v2],
        commitMessage="restore retriever",
    )["versionId"]
    minted = [v for v in (v1, v2, v3) if isinstance(v, str) and v]
    assert len(set(minted)) == 3, (
        f"the three versions gave {len(set(minted))} distinct non-empty ids, wanted 3"
    )
    third = cb.get_configuration_bundle(bundleId=bundle_id)
    assert third["versionId"] == v3, "latest read does not point at the third version"
    assert _configs(third) == {"planner": planner, "retriever": {"top_k": 8}}, (
        f"a full replacement map read back as {_configs(third)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
