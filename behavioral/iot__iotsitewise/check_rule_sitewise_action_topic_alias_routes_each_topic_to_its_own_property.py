"""rule-sitewise-action-topic-alias-routes-each-topic-to-its-own-property."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError, EndpointConnectionError

from behavioral_harness import tags

CHECK = "rule-sitewise-action-topic-alias-routes-each-topic-to-its-own-property"
GROUP = "rule-actions"
SERVICES = ["iot", "iotsitewise"]

_ASSET_WAIT_S = 240.0
_LAND_WAIT_S = 30.0
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _uuid(value, what: str) -> str:
    """SiteWise ids are lowercase UUIDs; a malformed one fails where it is first returned."""
    assert isinstance(value, str) and _UUID.match(value), f"{what} is not a UUID: {value!r}"
    return value


def _absent(call, code: str) -> bool:
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return True
        raise
    return False


def _guarded(call, code: str):
    """Cleanup wrapper: ``code`` means already deleted, anything else raises."""

    def inner() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return inner


def _until(ctx, read, ok, what: str, budget_s: float = _ASSET_WAIT_S):
    """Bounded poll of ``read()`` until ``ok`` accepts it."""
    left = ctx.time_left()
    span = budget_s if left is None else min(budget_s, max(left - 30.0, 5.0))
    deadline = time.monotonic() + span
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {span:.0f}s, last {got!r}")
        time.sleep(2.0)


def _state(sw, asset_id: str) -> str:
    return sw.describe_asset(assetId=asset_id)["assetStatus"]["state"]


def _value_of(sw, asset_id: str, prop_id: str):
    held = sw.get_asset_property_value(assetId=asset_id, propertyId=prop_id).get("propertyValue")
    return None if held is None else held["value"].get("doubleValue")


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "concern:eventing",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An iotSiteWise action whose propertyAlias is ${topic()} writes each message to the asset
    property whose alias equals the topic it arrived on, and to no other property.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iotsitewise-rule-action.html
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    sw = ctx.client("iotsitewise")

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-xsvc-pump-model-"),
        assetModelProperties=[
            {"name": name, "dataType": "DOUBLE", "unit": unit, "type": {"measurement": {}}}
            for name, unit in (("flow", "l/s"), ("head", "m"))
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]

    def drop_model() -> None:
        _guarded(lambda: sw.delete_asset_model(assetModelId=model_id), "ResourceNotFoundException")()
        _until(
            ctx,
            lambda: _absent(
                lambda: sw.describe_asset_model(assetModelId=model_id), "ResourceNotFoundException"
            ),
            bool,
            f"asset model {model_id} deleted",
        )

    ctx.on_cleanup(drop_model)
    _uuid(model_id, "CreateAssetModel assetModelId")
    model = _until(
        ctx,
        lambda: sw.describe_asset_model(assetModelId=model_id),
        lambda m: m["assetModelStatus"]["state"] in ("ACTIVE", "FAILED"),
        "asset model settled",
    )
    assert model["assetModelStatus"]["state"] == "ACTIVE", (
        f"asset model settled as {model['assetModelStatus']!r}"
    )
    ids = {
        p["name"]: _uuid(p["id"], f"property {p['name']!r} id") for p in model["assetModelProperties"]
    }
    assert sorted(ids) == ["flow", "head"], f"asset model lists properties {sorted(ids)!r}"

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-xsvc-pump-"), assetModelId=model_id, tags={"sim2real": CHECK}
    )["assetId"]

    def drop_asset() -> None:
        _guarded(lambda: sw.delete_asset(assetId=asset_id), "ResourceNotFoundException")()
        _until(
            ctx,
            lambda: _absent(lambda: sw.describe_asset(assetId=asset_id), "ResourceNotFoundException"),
            bool,
            f"asset {asset_id} deleted",
        )

    ctx.on_cleanup(drop_asset)
    _uuid(asset_id, "CreateAsset assetId")
    settled = _until(ctx, lambda: _state(sw, asset_id), lambda s: s in ("ACTIVE", "FAILED"), "asset")
    assert settled == "ACTIVE", f"asset settled as {settled!r}"

    root = f"sim2real/{ctx.unique_name('pump-')}"
    aliases = {name: f"{root}/{name}" for name in ids}
    for name, alias in aliases.items():
        sw.update_asset_property(assetId=asset_id, propertyId=ids[name], propertyAlias=alias)
        _until(ctx, lambda: _state(sw, asset_id), lambda s: s == "ACTIVE", f"alias on {name}")
    described = {
        p["name"]: p.get("alias") for p in sw.describe_asset(assetId=asset_id)["assetProperties"]
    }
    assert described == aliases, f"asset properties carry aliases {described!r}, expected {aliases!r}"

    role_name = ctx.unique_name("sim2real-xsvc-pump-rule-")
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
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    allow = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "iotsitewise:BatchPutAssetPropertyValue", "Resource": "*"}
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="ingest", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(
        _guarded(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="ingest"), "NoSuchEntity")
    )

    rule_name = ctx.unique_name("sim2real_xsvc_pump_").replace("-", "_")
    payload = {
        "sql": f"SELECT * FROM '{root}/+'",
        "awsIotSqlVersion": "2016-03-23",
        "ruleDisabled": False,
        "actions": [
            {
                "iotSiteWise": {
                    "roleArn": role_arn,
                    "putAssetPropertyValueEntries": [
                        {
                            "propertyAlias": "${topic()}",
                            "propertyValues": [
                                {
                                    "value": {"doubleValue": "${v}"},
                                    "timestamp": {"timeInSeconds": "${t}"},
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
            # A just-created role is refused until IoT can assume it.
            if err["Code"] != "InvalidRequestException" or "unable to assume role" not in err["Message"]:
                raise
            if attempt == 7:
                raise
            time.sleep(min(2.0 * 2**attempt, 20.0))
    ctx.on_cleanup(_guarded(lambda: iot.delete_topic_rule(ruleName=rule_name), "ResourceNotFoundException"))

    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    data = ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))

    base = int(time.time()) - 120

    def send(topic: str, v: float, t: int) -> None:
        for attempt in range(8):
            try:
                data.publish(topic=topic, qos=1, payload=json.dumps({"v": v, "t": str(t)}).encode())
                return
            except EndpointConnectionError:
                # A fresh data endpoint name can take a few seconds to resolve.
                if attempt == 7:
                    raise
                time.sleep(min(2.0 * 2**attempt, 15.0))

    def history(name: str) -> list:
        pages = sw.get_paginator("get_asset_property_value_history").paginate(
            assetId=asset_id, propertyId=ids[name], startDate=base - 60, endDate=base + 3600
        )
        return [v["value"].get("doubleValue") for p in pages for v in p["assetPropertyValueHistory"]]

    # The role's grant can lag its creation: send on the flow topic until one value is stored.
    flow_sent: list[float] = []
    seen = None
    for n in range(6):
        flow_sent.append(float(n))
        send(aliases["flow"], float(n), base + n)
        stop = time.monotonic() + _LAND_WAIT_S
        seen = _value_of(sw, asset_id, ids["flow"])
        while seen is None and time.monotonic() < stop:
            time.sleep(2.0)
            seen = _value_of(sw, asset_id, ids["flow"])
        if seen is not None:
            break
    assert seen is not None, "no value published on the flow topic reached the flow property"

    # The rule now delivers: time one flow message to size how long the head property must stay empty.
    flow_sent.append(8.75)
    send(aliases["flow"], 8.75, base + 30)
    start = time.monotonic()
    _until(ctx, lambda: history("flow"), lambda vals: 8.75 in vals, "timed flow value stored", 60.0)
    window = max(10.0, 3.0 * (time.monotonic() - start))
    stop = time.monotonic() + window
    while True:
        head_values, head_latest = history("head"), _value_of(sw, asset_id, ids["head"])
        assert (head_values, head_latest) == ([], None), (
            f"the head property holds history {head_values!r} and latest {head_latest!r} within "
            f"{window:.0f}s though only the flow topic was published to"
        )
        if time.monotonic() > stop:
            break
        time.sleep(2.0)

    # Distinct values and timestamps per topic, so a message written to both properties shows in both.
    send(aliases["head"], 37.25, base + 60)
    flow_sent.append(12.5)
    send(aliases["flow"], 12.5, base + 61)
    head = _until(ctx, lambda: history("head"), lambda vals: 37.25 in vals, "head value stored", 60.0)
    flow = _until(ctx, lambda: history("flow"), lambda vals: 12.5 in vals, "flow value stored", 60.0)
    assert head == [37.25], f"the head property history is {head!r}, expected only [37.25]"
    strays = [v for v in flow if v not in flow_sent]
    assert strays == [], (
        f"the flow property history {flow!r} holds {strays!r}, not sent on the flow topic {flow_sent!r}"
    )
    # The latest-value read is eventually consistent with the history read.
    _until(
        ctx,
        lambda: (_value_of(sw, asset_id, ids["head"]), _value_of(sw, asset_id, ids["flow"])),
        lambda got: got == (37.25, 12.5),
        "latest values head=37.25 flow=12.5",
        60.0,
    )

    by_alias = _until(
        ctx,
        lambda: sw.get_asset_property_value(propertyAlias=aliases["head"]).get("propertyValue"),
        lambda pv: pv is not None,
        "read by the head alias",
        60.0,
    )
    assert by_alias["value"] == {"doubleValue": 37.25}, (
        f"reading by the head alias returned {by_alias['value']!r}, expected doubleValue 37.25"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
