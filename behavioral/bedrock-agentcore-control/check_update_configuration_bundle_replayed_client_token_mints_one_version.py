"""update-configuration-bundle-replayed-client-token-mints-one-version."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-bundle-replayed-client-token-mints-one-version"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]

_COMPONENT = "routingRules"
_VERSION_ID = r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An UpdateConfigurationBundle sent twice with one clientToken and identical parameters
    returns the same versionId both times and adds one version, while a new token adds another.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_UpdateConfigurationBundle.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    name = re.sub(r"[^A-Za-z0-9]", "", ctx.unique_name("sim2realcbidem"))[:90]

    created = bac.create_configuration_bundle(
        bundleName=name,
        components={_COMPONENT: {"configuration": {"weight": "base"}}},
        commitMessage="baseline routing weights",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    assert re.fullmatch(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}", bundle_id), (
        f"create returned a bundleId of {len(bundle_id)} chars off its pattern"
    )
    ctx.on_cleanup(
        _teardown(lambda: bac.delete_configuration_bundle(bundleId=bundle_id), "ResourceNotFoundException")
    )
    base_version = created["versionId"]
    assert re.fullmatch(_VERSION_ID, base_version), "create returned a versionId that is not a lowercase UUID"

    token = str(uuid.uuid4())

    def _update(client_token, weight, parent):
        return bac.update_configuration_bundle(
            bundleId=bundle_id,
            clientToken=client_token,
            components={_COMPONENT: {"configuration": {"weight": weight}}},
            parentVersionIds=[parent],
            commitMessage="shift routing weight",
        )

    first = _update(token, "shifted", base_version)
    assert re.fullmatch(_VERSION_ID, first["versionId"]), (
        "the update returned a versionId that is not a lowercase UUID"
    )
    try:
        replay = _update(token, "shifted", base_version)
    except ClientError as exc:
        raise AssertionError(f"the replayed update was refused: {exc.response['Error']!r}") from exc
    assert first["versionId"] != base_version, (
        f"the update returned the base version {first['versionId']!r} instead of a new one"
    )
    assert replay["versionId"] == first["versionId"], (
        f"the replayed update returned version {replay['versionId']!r}, "
        f"the first returned {first['versionId']!r}"
    )
    assert replay["bundleId"] == bundle_id, f"replay named bundle {replay['bundleId']!r}"

    after_replay = _version_ids(bac, bundle_id)
    assert after_replay == {base_version, first["versionId"]}, (
        f"after the replay the bundle holds {len(after_replay)} versions, expected the base and "
        f"one update (2); unexpected extras: {sorted(after_replay - {base_version, first['versionId']})!r}"
    )

    stored = bac.get_configuration_bundle_version(bundleId=bundle_id, versionId=first["versionId"])
    weight = stored["components"][_COMPONENT]["configuration"]["weight"]
    assert weight == "shifted", f"the update's version stores weight {weight!r}, expected 'shifted'"

    # A fresh token is a new request: built on the latest version, it mints a third one.
    fresh = _update(str(uuid.uuid4()), "shifted", first["versionId"])
    assert re.fullmatch(_VERSION_ID, fresh["versionId"]), (
        "a fresh-token update returned a versionId that is not a lowercase UUID"
    )
    assert fresh["versionId"] not in (base_version, first["versionId"]), (
        f"an update under a new token returned an existing version {fresh['versionId']!r}"
    )
    final = _version_ids(bac, bundle_id)
    assert final == after_replay | {fresh["versionId"]}, (
        f"after the fresh-token update the bundle holds {len(final)} versions, expected 3"
    )


def _version_ids(bac, bundle_id):
    """Every versionId of the bundle, following nextToken."""
    ids, kwargs = set(), {"bundleId": bundle_id}
    while True:
        page = bac.list_configuration_bundle_versions(**kwargs)
        ids.update(v["versionId"] for v in page["versions"])
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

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
