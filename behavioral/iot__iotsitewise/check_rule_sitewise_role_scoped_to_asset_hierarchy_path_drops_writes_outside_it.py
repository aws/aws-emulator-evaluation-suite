"""rule-sitewise-role-scoped-to-asset-hierarchy-path-drops-writes-outside-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError, EndpointConnectionError

from behavioral_harness import tags

CHECK = "rule-sitewise-role-scoped-to-asset-hierarchy-path-drops-writes-outside-it"
GROUP = "rule-actions"
SERVICES = ["iot", "iotsitewise"]

_ASSET_WAIT_S = 240.0
_LANDING_WAIT_S = 30.0
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _uuid(value, what: str) -> str:
    """SiteWise ids are lowercase UUIDs; a malformed one fails where it is first returned."""
    assert isinstance(value, str) and _UUID.match(value), f"{what} is not a UUID: {value!r}"
    return value


def _missing(read, code: str) -> bool:
    """True once ``read()`` answers ``code``; any other refusal propagates."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return True
        raise
    return False


def _undo(fn, code: str):
    """A cleanup calling ``fn()`` that treats only ``code`` as already undone."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return go


def _poll(ctx, read, ready, label: str, budget_s: float = _ASSET_WAIT_S):
    """Re-read until ``ready(value)``, bounded by the budget and the check's remaining time."""
    left = ctx.time_left()
    cap = budget_s if left is None else min(budget_s, max(left - 30.0, 5.0))
    stop = time.monotonic() + cap
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label} not reached within {cap:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _new_model(ctx, sw, **spec) -> dict:
    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-xsvc-tree-model-"), tags={"sim2real": CHECK}, **spec
    )["assetModelId"]

    def drop() -> None:
        _undo(lambda: sw.delete_asset_model(assetModelId=model_id), "ResourceNotFoundException")()
        _poll(
            ctx,
            lambda: _missing(
                lambda: sw.describe_asset_model(assetModelId=model_id), "ResourceNotFoundException"
            ),
            bool,
            f"asset model {model_id} deleted",
        )

    ctx.on_cleanup(drop)
    _uuid(model_id, "CreateAssetModel assetModelId")
    model = _poll(
        ctx,
        lambda: sw.describe_asset_model(assetModelId=model_id),
        lambda m: m["assetModelStatus"]["state"] in ("ACTIVE", "FAILED"),
        f"asset model {model_id} settled",
    )
    assert model["assetModelStatus"]["state"] == "ACTIVE", (
        f"asset model settled as {model['assetModelStatus']!r}"
    )
    return model


def _new_asset(ctx, sw, model_id: str) -> str:
    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-xsvc-tree-"), assetModelId=model_id, tags={"sim2real": CHECK}
    )["assetId"]

    def drop() -> None:
        _undo(lambda: sw.delete_asset(assetId=asset_id), "ResourceNotFoundException")()
        _poll(
            ctx,
            lambda: _missing(lambda: sw.describe_asset(assetId=asset_id), "ResourceNotFoundException"),
            bool,
            f"asset {asset_id} deleted",
        )

    ctx.on_cleanup(drop)
    _uuid(asset_id, "CreateAsset assetId")
    asset = _poll(
        ctx,
        lambda: sw.describe_asset(assetId=asset_id),
        lambda a: a["assetStatus"]["state"] in ("ACTIVE", "FAILED"),
        f"asset {asset_id} settled",
    )
    assert asset["assetStatus"]["state"] == "ACTIVE", f"asset settled as {asset['assetStatus']!r}"
    return asset_id


def _send(data, topic: str, body: dict) -> None:
    """Publish once; a fresh data endpoint may need a few seconds before its name resolves."""
    for attempt in range(8):
        try:
            data.publish(topic=topic, qos=1, payload=json.dumps(body).encode())
            return
        except EndpointConnectionError:
            if attempt == 7:
                raise
            time.sleep(min(2.0 * 2**attempt, 15.0))


def _readings(sw, asset_id: str, prop_id: str, since: int) -> list:
    pages = sw.get_paginator("get_asset_property_value_history").paginate(
        assetId=asset_id, propertyId=prop_id, startDate=since, endDate=since + 3600
    )
    return [v["value"].get("doubleValue") for p in pages for v in p["assetPropertyValueHistory"]]


@tags(
    "axis:negative-delivery",
    "cap:c3",
    "cap:c7",
    "concern:data-plane",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A rule role allowed BatchPutAssetPropertyValue only under one root's iotsitewise:assetHierarchyPath
    stores readings for that root's child, drops those for an unattached asset, and stores them for
    that asset once it is associated under the root.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iotsitewise-rule-action.html
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    sw = ctx.client("iotsitewise")

    leaf_model = _new_model(
        ctx,
        sw,
        assetModelProperties=[
            {"name": "level", "dataType": "DOUBLE", "unit": "m", "type": {"measurement": {}}}
        ],
    )
    prop_id = _uuid(
        next(p["id"] for p in leaf_model["assetModelProperties"] if p["name"] == "level"),
        "the level property id",
    )
    root_model = _new_model(
        ctx,
        sw,
        assetModelHierarchies=[{"name": "tanks", "childAssetModelId": leaf_model["assetModelId"]}],
    )
    hierarchy_id = _uuid(
        next(h["id"] for h in root_model["assetModelHierarchies"] if h["name"] == "tanks"),
        "the tanks hierarchy id",
    )

    root_id = _new_asset(ctx, sw, root_model["assetModelId"])
    member_id = _new_asset(ctx, sw, leaf_model["assetModelId"])
    outsider_id = _new_asset(ctx, sw, leaf_model["assetModelId"])

    def attach(child: str) -> None:
        sw.associate_assets(assetId=root_id, hierarchyId=hierarchy_id, childAssetId=child)

        def detach() -> None:
            _undo(
                lambda: sw.disassociate_assets(
                    assetId=root_id, hierarchyId=hierarchy_id, childAssetId=child
                ),
                "ResourceNotFoundException",
            )()
            _poll(
                ctx,
                lambda: sw.describe_asset(assetId=root_id)["assetStatus"]["state"],
                lambda st: st == "ACTIVE",
                "root asset ACTIVE after disassociation",
            )

        ctx.on_cleanup(detach)
        _poll(
            ctx,
            lambda: [
                s["id"]
                for p in sw.get_paginator("list_associated_assets").paginate(
                    assetId=root_id, hierarchyId=hierarchy_id, traversalDirection="CHILD"
                )
                for s in p["assetSummaries"]
            ],
            lambda ids: child in ids,
            f"asset {child} listed under the root",
        )
        _poll(
            ctx,
            lambda: sw.describe_asset(assetId=root_id)["assetStatus"]["state"],
            lambda st: st == "ACTIVE",
            "root asset ACTIVE after association",
        )

    attach(member_id)

    role_name = ctx.unique_name("sim2real-xsvc-tree-rule-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "iot.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    scoped = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "iotsitewise:BatchPutAssetPropertyValue",
                "Resource": "*",
                "Condition": {
                    "StringLike": {
                        "iotsitewise:assetHierarchyPath": [f"/{root_id}", f"/{root_id}/*"]
                    }
                },
            }
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="root-only", PolicyDocument=json.dumps(scoped))
    ctx.on_cleanup(
        _undo(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="root-only"), "NoSuchEntity")
    )

    topic = f"sim2real/{ctx.unique_name('tree-')}/level"
    rule_name = ctx.unique_name("sim2real_xsvc_tree_").replace("-", "_")
    payload = {
        "sql": f"SELECT * FROM '{topic}'",
        "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": False,
        "actions": [
            {
                "iotSiteWise": {
                    "roleArn": role_arn,
                    "putAssetPropertyValueEntries": [
                        {
                            "assetId": "${target}",
                            "propertyId": "${prop}",
                            "propertyValues": [
                                {
                                    "value": {"doubleValue": "${level}"},
                                    "timestamp": {"timeInSeconds": "${sec}"},
                                }
                            ],
                        }
                    ],
                }
            }
        ],
    }
    for attempt in range(8):
        try:
            iot.create_topic_rule(ruleName=rule_name, topicRulePayload=payload, tags=f"sim2real={CHECK}")
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # IoT checks it can assume the role; a role created seconds ago is not assumable yet.
            if err["Code"] != "InvalidRequestException" or "unable to assume role" not in err["Message"]:
                raise
            if attempt == 7:
                raise
            time.sleep(min(2.0 * 2**attempt, 20.0))
    ctx.on_cleanup(_undo(lambda: iot.delete_topic_rule(ruleName=rule_name), "ResourceNotFoundException"))

    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    data = ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))
    since = int(time.time()) - 600
    counter = iter(range(1, 1000))

    def write(asset_id: str) -> float:
        n = next(counter)
        level = round(n + 0.5, 1)
        _send(data, topic, {"target": asset_id, "prop": prop_id, "level": level, "sec": str(since + n)})
        return level

    def deliver(asset_id: str, label: str) -> list[float]:
        """Send until one of these readings for ``asset_id`` is stored, as a grant can lag a change;
        returns the levels sent."""
        sent: list[float] = []
        for _ in range(6):
            sent.append(write(asset_id))
            start = time.monotonic()
            while time.monotonic() - start < _LANDING_WAIT_S:
                if set(_readings(sw, asset_id, prop_id, since)) & set(sent):
                    return sent
                time.sleep(1.0)
        raise AssertionError(f"none of the readings {sent!r} for the {label} asset was stored")

    deliver(member_id, "child")
    # The role now works: time one clean delivery to size the absence window.
    probe = write(member_id)
    start = time.monotonic()
    _poll(
        ctx,
        lambda: _readings(sw, member_id, prop_id, since),
        lambda vals: probe in vals,
        "the timed child reading stored",
        budget_s=60.0,
    )
    latency = time.monotonic() - start

    refused = write(outsider_id)
    window = max(10.0, 3.0 * latency)
    stop = time.monotonic() + window
    leaked: list = []
    latest = None
    while time.monotonic() < stop and not leaked and latest is None:
        leaked = _readings(sw, outsider_id, prop_id, since)
        latest = sw.get_asset_property_value(assetId=outsider_id, propertyId=prop_id).get(
            "propertyValue"
        )
        time.sleep(1.0)
    assert (leaked, latest) == ([], None), (
        f"the unattached asset stored history {leaked!r} and latest value {latest!r} within "
        f"{window:.0f}s although its hierarchy path is outside the role's condition"
    )
    control = write(member_id)
    _poll(
        ctx,
        lambda: _readings(sw, member_id, prop_id, since),
        lambda vals: control in vals,
        "the child reading sent after the dropped one",
        budget_s=60.0,
    )

    attach(outsider_id)
    after = deliver(outsider_id, "newly attached")
    fresh = write(outsider_id)
    after.append(fresh)
    stored = _poll(
        ctx,
        lambda: _readings(sw, outsider_id, prop_id, since),
        lambda vals: fresh in vals,
        "a reading sent to the newly attached asset stored",
        budget_s=60.0,
    )
    assert refused not in stored, (
        f"the reading {refused!r} sent before the asset was attached appeared later: {stored!r}"
    )
    assert set(stored) <= set(after), (
        f"the newly attached asset stored {stored!r}; only readings sent after attaching, "
        f"{after!r}, were expected"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
