"""metric-attribution-sum-of-reserved-field-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-attribution-sum-of-reserved-field-rejected"
GROUP = "metric-attribution"
SERVICES = ["personalize"]

_SCHEMA = json.dumps({
    "type": "record",
    "name": "Interactions",
    "namespace": "com.amazonaws.personalize.schema",
    "fields": [
        {"name": "USER_ID", "type": "string"},
        {"name": "ITEM_ID", "type": "string"},
        {"name": "TIMESTAMP", "type": "long"},
        {"name": "EVENT_TYPE", "type": "string"},
        {"name": "EVENT_VALUE", "type": "float"},
    ],
    "version": "1.0",
})
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "personalize.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_PUBLISH = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"}],
})
_GONE = "ResourceNotFoundException"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_status(ctx, read, want: str, what: str) -> dict:
    """Poll ``read()`` until its status is ``want``; a failed status or the deadline raises."""
    left = ctx.time_left()
    cap = 240.0 if left is None else max(5.0, min(240.0, left - 120.0))
    deadline = time.monotonic() + cap
    while True:
        item = read()
        if item["status"] == want:
            return item
        if "FAILED" in item["status"]:
            raise AssertionError(f"{what} reached {item['status']!r}: {item.get('failureReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {item['status']!r} after {cap:.0f}s")
        time.sleep(2)


def _delete_and_wait(delete, read, what: str) -> None:
    """Delete, then poll ``read()`` until it answers not-found."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return
        raise
    deadline = time.monotonic() + 55.0
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable 55s after its delete")
        time.sleep(2)


def _create_attribution(pz, **kwargs) -> str:
    """CreateMetricAttribution, retried while a new role has not yet reached Personalize."""
    delay, attempt = 2.0, 1
    while True:
        try:
            return pz.create_metric_attribution(**kwargs)["metricAttributionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt >= 8:
                raise
        time.sleep(delay)
        delay, attempt = min(delay * 2, 16.0), attempt + 1


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _metric_names(pz, arn: str) -> list[str]:
    pages = pz.get_paginator("list_metric_attribution_metrics").paginate(metricAttributionArn=arn)
    return sorted(m["metricName"] for page in pages for m in page["metrics"])


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateMetricAttribution refuses an added SUM() metric over a reserved interactions field and
    adds nothing, while the same metric summing the schema's own float field is added.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/creating-metric-attribution.html
    """
    pz = ctx.client("personalize")
    arn_prefix = rf"arn:[^:]+:personalize:{re.escape(ctx.region)}:{ctx.account}:"
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-pzsm-role-")
    group_name = ctx.unique_name("sim2real-pzsm-grp-")
    schema_name = ctx.unique_name("sim2real-pzsm-sch-")
    dataset_name = ctx.unique_name("sim2real-pzsm-ds-")
    attribution_name = ctx.unique_name("sim2real-pzsm-ma-")
    marker = [{"tagKey": "sim2real", "tagValue": CHECK}]

    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    role_pattern = rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}"
    assert re.fullmatch(role_pattern, role_arn), (
        f"CreateRole answered ARN {role_arn!r} for role {role_name!r}"
    )
    iam.put_role_policy(RoleName=role_name, PolicyName="publish-metrics", PolicyDocument=_PUBLISH)
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role_policy(
        RoleName=r, PolicyName="publish-metrics"), "NoSuchEntity"))

    group_arn = pz.create_dataset_group(name=group_name, tags=marker)["datasetGroupArn"]
    ctx.on_cleanup(lambda g=group_arn: _delete_and_wait(
        lambda: pz.delete_dataset_group(datasetGroupArn=g),
        lambda: pz.describe_dataset_group(datasetGroupArn=g), "dataset group"))
    assert re.fullmatch(rf"{arn_prefix}dataset-group/{re.escape(group_name)}", group_arn), (
        f"CreateDatasetGroup answered ARN {group_arn!r} for group {group_name!r}"
    )
    _until_status(ctx, lambda: pz.describe_dataset_group(datasetGroupArn=group_arn)["datasetGroup"],
                  "ACTIVE", "dataset group")

    schema_arn = pz.create_schema(name=schema_name, schema=_SCHEMA)["schemaArn"]
    ctx.on_cleanup(_teardown(lambda s=schema_arn: pz.delete_schema(schemaArn=s), _GONE))
    assert re.fullmatch(rf"{arn_prefix}schema/{re.escape(schema_name)}", schema_arn), (
        f"CreateSchema answered ARN {schema_arn!r} for schema {schema_name!r}"
    )
    dataset_arn = pz.create_dataset(name=dataset_name, datasetGroupArn=group_arn,
                                    schemaArn=schema_arn, datasetType="Interactions",
                                    tags=marker)["datasetArn"]
    ctx.on_cleanup(lambda d=dataset_arn: _delete_and_wait(
        lambda: pz.delete_dataset(datasetArn=d),
        lambda: pz.describe_dataset(datasetArn=d), "dataset"))
    assert re.fullmatch(rf"{arn_prefix}dataset/{re.escape(group_name)}/INTERACTIONS",
                        dataset_arn), (
        f"CreateDataset answered ARN {dataset_arn!r} in group {group_name!r}"
    )
    _until_status(ctx, lambda: pz.describe_dataset(datasetArn=dataset_arn)["dataset"],
                  "ACTIVE", "dataset")

    metrics = [
        {"eventType": "view", "metricName": "viewTally", "expression": "SAMPLECOUNT()"},
        {"eventType": "rate", "metricName": "rateTally", "expression": "SAMPLECOUNT()"},
    ]
    attribution_arn = _create_attribution(
        pz, name=attribution_name, datasetGroupArn=group_arn, metrics=metrics,
        metricsOutputConfig={"roleArn": role_arn})
    ctx.on_cleanup(lambda a=attribution_arn: _delete_and_wait(
        lambda: pz.delete_metric_attribution(metricAttributionArn=a),
        lambda: pz.describe_metric_attribution(metricAttributionArn=a), "metric attribution"))
    assert re.fullmatch(rf"{arn_prefix}metric-attribution/{re.escape(attribution_name)}",
                        attribution_arn), (
        f"CreateMetricAttribution answered ARN {attribution_arn!r} for {attribution_name!r}"
    )
    _until_status(ctx, lambda: pz.describe_metric_attribution(
        metricAttributionArn=attribution_arn)["metricAttribution"], "ACTIVE", "metric attribution")

    string_sum = {"eventType": "rate", "metricName": "rateSum",
                  "expression": "SUM(INTERACTIONS.EVENT_TYPE)"}
    got = _refusal(lambda: pz.update_metric_attribution(
        metricAttributionArn=attribution_arn, addMetrics=[string_sum]))
    want = ("InvalidInputException",
            "The following fields cannot be used: ITEM_ID, USER_ID, TIMESTAMP, or EVENT_TYPE")
    assert got == want, f"SUM over EVENT_TYPE answered {got!r}, expected {want!r}"

    unchanged = _metric_names(pz, attribution_arn)
    assert unchanged == ["RATETALLY", "VIEWTALLY"], (
        f"after the refused addition the attribution lists {unchanged!r}"
    )

    # Positive control: the same metric summing the schema's float column.
    numeric_sum = dict(string_sum, expression="SUM(INTERACTIONS.EVENT_VALUE)")
    pz.update_metric_attribution(metricAttributionArn=attribution_arn, addMetrics=[numeric_sum])
    _until_status(ctx, lambda: pz.describe_metric_attribution(
        metricAttributionArn=attribution_arn)["metricAttribution"], "ACTIVE", "updated attribution")
    added = [m for page in pz.get_paginator("list_metric_attribution_metrics").paginate(
        metricAttributionArn=attribution_arn) for m in page["metrics"] if m["metricName"] == "RATESUM"]
    want_added = [{"eventType": "RATE", "metricName": "RATESUM",
                   "expression": "SUM(INTERACTIONS.EVENT_VALUE)"}]
    assert added == want_added, f"the added numeric SUM metric reads {added!r}, want {want_added!r}"
    held = _metric_names(pz, attribution_arn)
    assert held == ["RATESUM", "RATETALLY", "VIEWTALLY"], f"the attribution lists {held!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
