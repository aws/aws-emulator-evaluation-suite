"""rule-sitewise-action-stores-payload-value-timestamp-and-quality."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError, EndpointConnectionError

from behavioral_harness import tags

CHECK = "rule-sitewise-action-stores-payload-value-timestamp-and-quality"
GROUP = "rule-actions"
SERVICES = ["iot", "iotsitewise"]

_ASSET_WAIT_S = 240.0
_ARRIVAL_WAIT_S = 30.0
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _uuid(value, what: str) -> str:
    """SiteWise ids are lowercase UUIDs; anything else fails here rather than downstream."""
    assert isinstance(value, str) and _UUID.match(value), f"{what} is not a UUID: {value!r}"
    return value


def _gone(fn, not_found: str) -> bool:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == not_found:
            return True
        raise
    return False


def _remove(undo, not_found: str):
    """A cleanup running ``undo()``; only ``not_found`` means the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != not_found:
                raise

    return run_undo


def _settle(ctx, read, done, what: str, budget_s: float = _ASSET_WAIT_S):
    """Poll ``read()`` until ``done(result)`` holds, within the check's remaining time."""
    left = ctx.time_left()
    limit = budget_s if left is None else min(budget_s, max(left - 30.0, 5.0))
    end = time.monotonic() + limit
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not settle within {limit:.0f}s; last read {got!r}")
        time.sleep(2.0)


def _drop_asset(ctx, sw, asset_id: str) -> None:
    _remove(lambda: sw.delete_asset(assetId=asset_id), "ResourceNotFoundException")()
    _settle(
        ctx,
        lambda: _gone(lambda: sw.describe_asset(assetId=asset_id), "ResourceNotFoundException"),
        bool,
        f"deletion of asset {asset_id}",
    )


def _drop_model(ctx, sw, model_id: str) -> None:
    _remove(lambda: sw.delete_asset_model(assetModelId=model_id), "ResourceNotFoundException")()
    _settle(
        ctx,
        lambda: _gone(
            lambda: sw.describe_asset_model(assetModelId=model_id), "ResourceNotFoundException"
        ),
        bool,
        f"deletion of asset model {model_id}",
    )


def _publish(ctx, data, topic: str, body: dict) -> None:
    """Publish once; a fresh data endpoint may need a few seconds before its name resolves."""
    for attempt in range(8):
        try:
            data.publish(topic=topic, qos=1, payload=json.dumps(body).encode())
            return
        except EndpointConnectionError:
            if attempt == 7:
                raise
            time.sleep(min(2.0 * 2**attempt, 15.0))


def _create_rule(iot, name: str, payload: dict, tag: str) -> None:
    """Create the rule, waiting out the seconds a new role takes before IoT can assume it."""
    for attempt in range(8):
        try:
            iot.create_topic_rule(ruleName=name, topicRulePayload=payload, tags=tag)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidRequestException" or "unable to assume role" not in err["Message"]:
                raise
            if attempt == 7:
                raise
            time.sleep(min(2.0 * 2**attempt, 20.0))


def _latest(sw, asset_id: str, prop_id: str):
    return sw.get_asset_property_value(assetId=asset_id, propertyId=prop_id).get("propertyValue")


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "concern:eventing",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An iotSiteWise rule action fills asset id, property id, value, timestamp and quality from
    substitution templates over the message, and SiteWise stores exactly that reading.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iotsitewise-rule-action.html
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    sw = ctx.client("iotsitewise")

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-xsvc-gauge-model-"),
        assetModelProperties=[
            {
                "name": "pressure",
                "dataType": "DOUBLE",
                "unit": "kPa",
                "type": {"measurement": {}},
            }
        ],
        tags={"sim2real": CHECK},
    )["assetModelId"]
    ctx.on_cleanup(lambda: _drop_model(ctx, sw, model_id))
    _uuid(model_id, "CreateAssetModel assetModelId")
    model = _settle(
        ctx,
        lambda: sw.describe_asset_model(assetModelId=model_id),
        lambda m: m["assetModelStatus"]["state"] in ("ACTIVE", "FAILED"),
        f"asset model {model_id}",
    )
    assert model["assetModelStatus"]["state"] == "ACTIVE", (
        f"asset model settled as {model['assetModelStatus']!r}"
    )
    prop_id = _uuid(
        next(p["id"] for p in model["assetModelProperties"] if p["name"] == "pressure"),
        "the pressure property id",
    )

    asset_id = sw.create_asset(
        assetName=ctx.unique_name("sim2real-xsvc-gauge-"),
        assetModelId=model_id,
        tags={"sim2real": CHECK},
    )["assetId"]
    ctx.on_cleanup(lambda: _drop_asset(ctx, sw, asset_id))
    _uuid(asset_id, "CreateAsset assetId")
    asset = _settle(
        ctx,
        lambda: sw.describe_asset(assetId=asset_id),
        lambda a: a["assetStatus"]["state"] in ("ACTIVE", "FAILED"),
        f"asset {asset_id}",
    )
    assert asset["assetStatus"]["state"] == "ACTIVE", f"asset settled as {asset['assetStatus']!r}"
    asset_arn = asset["assetArn"]

    role_name = ctx.unique_name("sim2real-xsvc-sw-rule-")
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
    ctx.on_cleanup(_remove(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "iotsitewise:BatchPutAssetPropertyValue",
                "Resource": asset_arn,
            }
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="put-values", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _remove(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="put-values"),
            "NoSuchEntity",
        )
    )

    topic = f"sim2real/{ctx.unique_name('gauge-')}/reading"
    rule_name = ctx.unique_name("sim2real_xsvc_sw_").replace("-", "_")
    _create_rule(
        iot,
        rule_name,
        {
            "sql": f"SELECT * FROM '{topic}'",
            "awsIotSqlVersion": "2016-03-23",
            "ruleDisabled": False,
            "actions": [
                {
                    "iotSiteWise": {
                        "roleArn": role_arn,
                        "putAssetPropertyValueEntries": [
                            {
                                "entryId": "${entry}",
                                "assetId": "${asset}",
                                "propertyId": "${prop}",
                                "propertyValues": [
                                    {
                                        "value": {"doubleValue": "${reading}"},
                                        "timestamp": {
                                            "timeInSeconds": "${sec}",
                                            "offsetInNanos": "${nanos}",
                                        },
                                        "quality": "${grade}",
                                    }
                                ],
                            }
                        ],
                    }
                }
            ],
        },
        f"sim2real={CHECK}",
    )
    ctx.on_cleanup(
        _remove(lambda: iot.delete_topic_rule(ruleName=rule_name), "ResourceNotFoundException")
    )

    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    data = ctx.client("iot-data", endpoint_url=ctx.endpoint_url(host))

    def message(n: int) -> dict:
        sec = int(time.time()) - 60 + n
        return {
            "entry": f"e{n}",
            "asset": asset_id,
            "prop": prop_id,
            "reading": round(100.0 + n + 0.375, 3),
            "sec": str(sec),
            "nanos": str(250_000_000 + n),
            "grade": "UNCERTAIN",
        }

    # The rule's role can take a few seconds to become usable: send until one reading lands.
    sent: list[dict] = []
    seen = None
    for n in range(6):
        body = message(n)
        sent.append(body)
        _publish(ctx, data, topic, body)
        end = time.monotonic() + _ARRIVAL_WAIT_S
        seen = _latest(sw, asset_id, prop_id)
        while seen is None and time.monotonic() < end:
            time.sleep(2.0)
            seen = _latest(sw, asset_id, prop_id)
        if seen is not None:
            break
    assert seen is not None, f"none of {len(sent)} published readings reached the asset property"

    final = message(20)
    _publish(ctx, data, topic, final)
    want_sec, want_nanos = int(final["sec"]), int(final["nanos"])
    got = _settle(
        ctx,
        lambda: _latest(sw, asset_id, prop_id),
        lambda v: v is not None and v["timestamp"]["timeInSeconds"] == want_sec,
        "the final reading on the asset property",
        budget_s=60.0,
    )
    assert got["value"] == {"doubleValue": final["reading"]}, (
        f"stored value {got['value']!r}, expected doubleValue {final['reading']!r}"
    )
    assert got["timestamp"] == {"timeInSeconds": want_sec, "offsetInNanos": want_nanos}, (
        f"stored timestamp {got['timestamp']!r}, expected {want_sec}s + {want_nanos}ns"
    )
    assert got["quality"] == "UNCERTAIN", f"stored quality {got['quality']!r}, expected 'UNCERTAIN'"

    history = _settle(
        ctx,
        lambda: sw.get_asset_property_value_history(
            assetId=asset_id,
            propertyId=prop_id,
            startDate=want_sec - 1,
            endDate=want_sec + 1,
            timeOrdering="ASCENDING",
        )["assetPropertyValueHistory"],
        bool,
        "the history around the final reading",
        budget_s=60.0,
    )
    assert [(h["value"], h["quality"]) for h in history] == [
        ({"doubleValue": final["reading"]}, "UNCERTAIN")
    ], f"history around the final reading's timestamp held {history!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
