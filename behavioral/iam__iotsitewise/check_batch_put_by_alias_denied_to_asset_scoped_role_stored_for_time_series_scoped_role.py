"""batch-put-by-alias-denied-to-asset-scoped-role-stored-for-time-series-scoped-role."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-put-by-alias-denied-to-asset-scoped-role-stored-for-time-series-scoped-role"
GROUP = "entry-authorization"
SERVICES = ["iam", "iotsitewise"]

_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_PUT = "iotsitewise:BatchPutAssetPropertyValue"


def _poll(ctx, about: str, fetch, accept, max_s: float = 240.0):
    """Fetch until ``accept(value)``; raises with the last value when the bound is spent."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    end = time.monotonic() + max(5.0, min(max_s, left - 60.0))
    wait = 1.0
    while True:
        value = fetch()
        if accept(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{about} not reached; last value {value!r}")
        time.sleep(wait)
        wait = min(wait * 1.5, 2.0)


def _not_found_soon(describe, label: str) -> None:
    """Wait (40 s at most) until ``describe()`` raises ResourceNotFoundException."""
    end = time.monotonic() + 40.0
    while True:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"{label} still answers 40 s into teardown")
        time.sleep(2.0)


def _delete_quietly(delete) -> None:
    """Run ``delete()``; ResourceNotFoundException means it is already gone."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_role(iam, role: str, policy: str) -> None:
    """Drop the inline policy and then the role, tolerating only NoSuchEntity."""
    for step in (lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
                 lambda: iam.delete_role(RoleName=role)):
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _make_role(ctx, iam, partition: str, policy: str, resources) -> tuple:
    """A role this account may assume whose only permission is BatchPut on ``resources``."""
    name = ctx.unique_name("sim2real-xsvc-swalias-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda r=name: _delete_role(iam, r, policy))
    assert arn == f"arn:{partition}:iam::{ctx.account}:role/{name}", f"role ARN has an unexpected form: {arn!r}"
    iam.put_role_policy(RoleName=name, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _PUT, "Resource": list(resources)}],
    }))
    return name, arn


def _session(ctx, sts, role_arn: str, session_name: str):
    """iotsitewise client for a new role session; AccessDenied is retried while trust propagates."""
    wait = 2.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(wait)
            wait = min(wait * 1.5, 8.0)
    return ctx.client("iotsitewise", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _tqv(value: float, ts: int) -> list:
    return [{"value": {"doubleValue": value}, "timestamp": {"timeInSeconds": ts, "offsetInNanos": 0},
             "quality": "GOOD"}]


def _send_until_accepted(client, entries, must_pass):
    """BatchPut ``entries`` until no id in ``must_pass`` fails with AccessDenied (policy propagation)."""
    failing, resp = set(must_pass), None
    wait = 2.0
    for attempt in range(10):
        try:
            resp = client.batch_put_asset_property_value(entries=entries)
        except ClientError as exc:
            # A new session's token can be refused for a moment before the service accepts it.
            if exc.response["Error"]["Code"] != "UnrecognizedClientException" or attempt == 9:
                raise
            time.sleep(wait)
            wait = min(wait * 1.5, 8.0)
            continue
        failing = {e["entryId"] for e in resp["errorEntries"]} & set(must_pass)
        if not failing:
            return resp
        kinds = {x["errorCode"] for e in resp["errorEntries"] for x in e["errors"]}
        assert kinds == {"AccessDeniedException"}, f"entries failed for another reason: {resp['errorEntries']!r}"
        if attempt < 9:
            time.sleep(wait)
            wait = min(wait * 1.5, 8.0)
    raise AssertionError(f"entries {sorted(failing)!r} still refused; last answer {resp!r}")


def _points(sw, asset_id: str, prop_id: str, start: int, end: int) -> list:
    hist = sw.get_asset_property_value_history(
        assetId=asset_id, propertyId=prop_id, startDate=start, endDate=end,
        timeOrdering="ASCENDING", maxResults=20,
    )["assetPropertyValueHistory"]
    return [(p["timestamp"]["timeInSeconds"], p["value"].get("doubleValue")) for p in hist]


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A role granted BatchPutAssetPropertyValue on an asset stores an entry addressed by asset and
    property id but is refused an entry addressed by that property's alias; a role granted the
    property's time-series resource stores the alias entry.

    Reference: https://docs.aws.amazon.com/iot-sitewise/latest/userguide/security_iam_service-with-iam-id-based-policies.html
    """
    sw = ctx.client("iotsitewise")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    region, account = ctx.region, ctx.account
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    marks = {"sim2real": CHECK}
    policy = "put-values"

    model_id = sw.create_asset_model(
        assetModelName=ctx.unique_name("sim2real-xsvc-kilnmodel-"),
        assetModelProperties=[{"name": "Temperature", "dataType": "DOUBLE", "type": {"measurement": {}}}],
        tags=marks,
    )["assetModelId"]
    assert _UUID_RE.fullmatch(model_id), f"assetModelId is not a lowercase UUID: {model_id!r}"
    owned, streams = [], []

    def _retire_model(m=model_id) -> None:
        for a in owned:
            _not_found_soon(lambda a=a: sw.describe_asset(assetId=a), f"asset {a}")
        # The alias's time series is deleted by alias once its asset is gone, then read absent.
        for s in streams:
            _delete_quietly(lambda s=s: sw.delete_time_series(alias=s))
            _not_found_soon(lambda s=s: sw.describe_time_series(alias=s), f"time series {s}")
        _delete_quietly(lambda: sw.delete_asset_model(assetModelId=m))

    ctx.on_cleanup(_retire_model)
    _poll(ctx, "asset model ACTIVE",
          lambda: sw.describe_asset_model(assetModelId=model_id)["assetModelStatus"]["state"],
          lambda s: s == "ACTIVE")

    asset_id = sw.create_asset(assetName=ctx.unique_name("sim2real-xsvc-kiln-"),
                               assetModelId=model_id, tags=marks)["assetId"]
    assert _UUID_RE.fullmatch(asset_id), f"assetId is not a lowercase UUID: {asset_id!r}"
    owned.append(asset_id)
    ctx.on_cleanup(lambda a=asset_id: _delete_quietly(lambda: sw.delete_asset(assetId=a)))

    # The asset-scoped role is made early so its policy propagates while the asset settles.
    asset_role, asset_role_arn = _make_role(
        ctx, iam, partition, policy, [f"arn:{partition}:iotsitewise:{region}:{account}:asset/{asset_id}"])

    desc = _poll(ctx, "asset ACTIVE", lambda: sw.describe_asset(assetId=asset_id),
                 lambda d: d["assetStatus"]["state"] == "ACTIVE")
    prop_id = desc["assetProperties"][0]["id"]
    assert _UUID_RE.fullmatch(prop_id), f"property id is not a UUID: {prop_id!r}"
    alias = f"/sim2real/{ctx.unique_name('kiln-')}/temperature"
    sw.update_asset_property(assetId=asset_id, propertyId=prop_id, propertyAlias=alias)
    streams.append(alias)
    _poll(ctx, "alias set and asset ACTIVE", lambda: sw.describe_asset(assetId=asset_id),
          lambda d: d["assetStatus"]["state"] == "ACTIVE"
          and d["assetProperties"][0].get("alias") == alias)

    now = int(time.time())
    t_seed, t_by_id, t_by_alias = now - 150, now - 100, now - 50
    seed = sw.batch_put_asset_property_value(
        entries=[{"entryId": "seed", "propertyAlias": alias, "propertyValues": _tqv(600.0, t_seed)}])
    assert seed["errorEntries"] == [], f"seeding by alias failed: {seed['errorEntries']!r}"
    series = _poll(ctx, "time series for the alias",
                   lambda: sw.describe_time_series(alias=alias),
                   lambda d: d.get("assetId") == asset_id, max_s=120.0)
    series_id = series["timeSeriesId"]
    assert _UUID_RE.fullmatch(series_id), f"timeSeriesId is not a lowercase UUID: {series_id!r}"
    series_arn = series["timeSeriesArn"]
    assert series_arn == f"arn:{partition}:iotsitewise:{region}:{account}:time-series/{series_id}", (
        f"timeSeriesArn has an unexpected form: {series_arn!r}"
    )
    _, series_role_arn = _make_role(ctx, iam, partition, policy, [series_arn])

    by_id = {"entryId": "by-id", "assetId": asset_id, "propertyId": prop_id,
             "propertyValues": _tqv(612.5, t_by_id)}
    by_alias = {"entryId": "by-alias", "propertyAlias": alias, "propertyValues": _tqv(640.25, t_by_alias)}

    session = "sim2real-alias"
    asset_sw = _session(ctx, sts, asset_role_arn, session)
    # Positive control and refusal in one request: the id-addressed entry is the allowed neighbour.
    mixed = _send_until_accepted(asset_sw, [by_id, by_alias], {"by-id"})
    errors = mixed["errorEntries"]
    assert [e["entryId"] for e in errors] == ["by-alias"], (
        f"expected only the alias-addressed entry to fail, got {errors!r}"
    )
    assert len(errors[0]["errors"]) == 1, f"alias entry carries {errors[0]['errors']!r}"
    err = errors[0]["errors"][0]
    caller = f"arn:{partition}:sts::{account}:assumed-role/{asset_role}/{session}"
    got = (err["errorCode"], err["errorMessage"])
    want = ("AccessDeniedException",
            f"User: {caller} is not authorized to perform: {_PUT} on resource: {alias} "
            f"because no identity-based policy allows the {_PUT} action")
    assert got == want, f"alias entry error was {got!r}, expected {want!r}"

    span = (now - 300, now + 60)
    after_refusal = _poll(ctx, "id-addressed point stored", lambda: _points(sw, asset_id, prop_id, *span),
                          lambda h: len(h) >= 2, max_s=120.0)
    # The history holds only those two points across reads spaced over a settled interval.
    for _ in range(4):
        after_refusal = _points(sw, asset_id, prop_id, *span)
        assert after_refusal == [(t_seed, 600.0), (t_by_id, 612.5)], (
            f"history after the refusal is {after_refusal!r}, expected the seed and the id-addressed point"
        )
        time.sleep(5.0)

    # Twin: the time-series-scoped role stores an alias entry with its own timestamp and value, so
    # a late store of the refused point would show beside it.
    t_twin = now - 25
    twin_entry = {"entryId": "twin", "propertyAlias": alias, "propertyValues": _tqv(655.75, t_twin)}
    series_sw = _session(ctx, sts, series_role_arn, session)
    twin = _send_until_accepted(series_sw, [twin_entry], {"twin"})
    assert twin["errorEntries"] == [], f"time-series role's alias entry was refused: {twin['errorEntries']!r}"
    final = _poll(ctx, "alias point stored", lambda: _points(sw, asset_id, prop_id, *span),
                  lambda h: len(h) >= 3, max_s=120.0)
    assert final == [(t_seed, 600.0), (t_by_id, 612.5), (t_twin, 655.75)], (
        f"history after the twin write is {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
