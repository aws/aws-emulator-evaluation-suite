"""put-record-with-undeclared-feature-rejected-until-feature-added."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-record-with-undeclared-feature-rejected-until-feature-added"
GROUP = "feature-store"
SERVICES = ["sagemaker"]

_DEFINITIONS = [
    {"FeatureName": "order_id", "FeatureType": "String"},
    {"FeatureName": "written_at", "FeatureType": "String"},
    {"FeatureName": "amount", "FeatureType": "Fractional"},
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _until(ctx, what: str, read, done, floor_s: float = 30.0):
    """Poll ``read()`` until ``done(value)``; raises with the last value when time runs out."""
    deadline = time.monotonic() + max(floor_s, min(240.0, ctx.time_left() - 60.0))
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read was {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _settle_then_delete(sm, name: str) -> None:
    """Delete the group once it is no longer creating or updating, which refuses a delete."""
    deadline = time.monotonic() + 45.0
    while time.monotonic() < deadline:
        d = sm.describe_feature_group(FeatureGroupName=name)
        busy = d["FeatureGroupStatus"] == "Creating" or (
            d.get("LastUpdateStatus", {}).get("Status") == "InProgress"
        )
        if not busy:
            break
        time.sleep(2.0)
    sm.delete_feature_group(FeatureGroupName=name)


def _record(fsr, name: str, key: str) -> dict:
    got = fsr.get_record(FeatureGroupName=name, RecordIdentifierValueAsString=key)
    return {f["FeatureName"]: f["ValueAsString"] for f in got.get("Record", [])}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """PutRecord naming a feature the group does not define is refused and stores nothing; once
    UpdateFeatureGroup adds that feature, the identical record is accepted and read back whole.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/dg/feature-store-update-feature-group.html
    """
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    name = ctx.unique_name("sim2real-behav-fsadd-")
    key = "order-0001"
    now = datetime.now(timezone.utc).replace(microsecond=0)
    t_control = (now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    t_widened = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName="order_id",
        EventTimeFeatureName="written_at",
        FeatureDefinitions=_DEFINITIONS,
        OnlineStoreConfig={"EnableOnlineStore": True},
        Description="records widened by a feature addition",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: _settle_then_delete(sm, n), "ResourceNotFound"))

    created = _until(
        ctx, "feature group reaches Created",
        lambda: sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"],
        lambda s: s == "Created",
    )
    assert created == "Created", f"feature group status is {created!r}, expected 'Created'"

    # Positive control: a record of exactly the declared features is stored.
    fsr.put_record(FeatureGroupName=name, Record=[
        {"FeatureName": "order_id", "ValueAsString": key},
        {"FeatureName": "written_at", "ValueAsString": t_control},
        {"FeatureName": "amount", "ValueAsString": "10.5"},
    ])
    control = {"order_id": key, "written_at": t_control, "amount": "10.5"}
    stored = _until(ctx, "control record is readable", lambda: _record(fsr, name, key),
                    lambda r: r == control)
    assert stored == control, f"GetRecord returned {stored!r}, expected {control!r}"

    widened = [
        {"FeatureName": "order_id", "ValueAsString": key},
        {"FeatureName": "written_at", "ValueAsString": t_widened},
        {"FeatureName": "amount", "ValueAsString": "42.0"},
        {"FeatureName": "coupon_code", "ValueAsString": "SPRING"},
    ]
    code, msg = _error(lambda: fsr.put_record(FeatureGroupName=name, Record=widened))
    refused = (
        "ValidationError",
        "Validation Error: Provided values for Feature(s) [coupon_code] which don't exist in "
        f"FeatureGroup [{name}].",
    )
    assert (code, msg) == refused, (
        f"PutRecord with an undefined feature was refused with {(code, msg)!r}"
    )

    after_refusal = _record(fsr, name, key)
    assert after_refusal == control, (
        f"the refused PutRecord changed the stored record to {after_refusal!r}; expected {control!r}"
    )

    added = sm.update_feature_group(
        FeatureGroupName=name,
        FeatureAdditions=[{"FeatureName": "coupon_code", "FeatureType": "String"}],
    )
    assert added["FeatureGroupArn"] == f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:feature-group/{name}", (
        f"UpdateFeatureGroup returned FeatureGroupArn {added['FeatureGroupArn']!r}"
    )
    update = _until(
        ctx, "feature addition completes",
        lambda: sm.describe_feature_group(FeatureGroupName=name).get("LastUpdateStatus", {}),
        lambda s: s.get("Status") == "Successful",
    )
    assert update.get("Status") == "Successful", f"LastUpdateStatus is {update!r}"

    # The addition may reach the write path after the describe reports it; retry only that refusal.
    attempts, delay = 0, 2.0
    while True:
        attempts += 1
        try:
            fsr.put_record(FeatureGroupName=name, Record=widened)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError" or attempts >= 8:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)

    expected = {"order_id": key, "written_at": t_widened, "amount": "42.0", "coupon_code": "SPRING"}
    final = _until(ctx, "widened record is readable", lambda: _record(fsr, name, key),
                   lambda r: r == expected)
    assert final == expected, f"GetRecord returned {final!r}, expected {expected!r}"

    meta = sm.describe_feature_metadata(FeatureGroupName=name, FeatureName="coupon_code")
    assert (meta["FeatureName"], meta["FeatureType"]) == ("coupon_code", "String"), (
        f"DescribeFeatureMetadata of the added feature returned {meta!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
