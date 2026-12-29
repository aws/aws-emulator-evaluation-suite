"""metric-attribution-without-output-role-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-attribution-without-output-role-rejected"
GROUP = "metric-attributions"
SERVICES = ["personalize"]

_SIM_TAG = [{"tagKey": "sim2real", "tagValue": CHECK}]
_INTERACTIONS = json.dumps({
    "type": "record",
    "name": "Interactions",
    "namespace": "com.amazonaws.personalize.schema",
    "fields": [
        {"name": "USER_ID", "type": "string"},
        {"name": "ITEM_ID", "type": "string"},
        {"name": "EVENT_TYPE", "type": "string"},
        {"name": "TIMESTAMP", "type": "long"},
    ],
    "version": "1.0",
})
_METRICS = [{"eventType": "purchase", "metricName": "PURCHASE_COUNT", "expression": "SAMPLECOUNT()"}]


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``call`` raises; a success raises."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _settle(ctx, read, wanted: str, what: str) -> dict:
    """Re-read ``read()`` until its ``status`` is ``wanted``; CREATE FAILED stops the wait."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(300.0, left - 90.0))
    pause = 1.0
    while True:
        item = read()
        if item["status"] == wanted:
            return item
        if item["status"] == "CREATE FAILED":
            raise AssertionError(f"{what} reached CREATE FAILED: {item.get('failureReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never reached {wanted}; last status {item['status']!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _remove(delete, describe, what: str, wait_s: float = 15.0):
    """A teardown that deletes, then waits until ``describe`` answers ResourceNotFoundException."""

    def undo() -> None:
        try:
            delete()
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            try:
                describe()
            except ClientError as err:
                if err.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(2.0)
        raise AssertionError(f"{what} still present {wait_s:.0f} s after its delete")

    return undo


def _listed_until(read, wanted: list) -> list:
    """Re-read a listing until it equals ``wanted`` (a list catches up after a write) or 60 s pass."""
    deadline = time.monotonic() + 60.0
    while True:
        seen = read()
        if seen == wanted or time.monotonic() > deadline:
            return seen
        time.sleep(2.0)


def _arn_partition(ctx, arn: str, service: str, resource: str, what: str) -> str:
    """Full-match ``arn`` as ``service``'s ARN for ``resource`` in this account; return its partition."""
    region = "" if service == "iam" else re.escape(ctx.region)
    shape = re.fullmatch(
        rf"arn:(aws[a-z-]*):{service}:{region}:{ctx.account}:{re.escape(resource)}", arn
    )
    assert shape, f"{what} came back as {arn!r}, not the {service} ARN for {resource!r}"
    return shape.group(1)


def _iam_undo(call):
    def undo() -> None:
        try:
            call()
        except ClientError as err:
            if err.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateMetricAttribution with a metricsOutputConfig lacking roleArn is refused with
    ValidationException and leaves the group without an attribution; adding the role is accepted.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/API_CreateMetricAttribution.html
    """
    pz = ctx.client("personalize")
    unchecked = ctx.client("personalize", config=Config(parameter_validation=False))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-marole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "personalize.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_iam_undo(lambda: iam.delete_role(RoleName=role)))
    _arn_partition(ctx, role_arn, "iam", f"role/{role}", "the created role ARN")
    iam.put_role_policy(
        RoleName=role,
        PolicyName="publish-attribution-metrics",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"}],
        }),
    )
    ctx.on_cleanup(_iam_undo(lambda: iam.delete_role_policy(
        RoleName=role, PolicyName="publish-attribution-metrics")))

    schema_name = ctx.unique_name("sim2real-masch-")
    schema_arn = pz.create_schema(name=schema_name, schema=_INTERACTIONS)["schemaArn"]
    ctx.on_cleanup(_remove(
        lambda: pz.delete_schema(schemaArn=schema_arn),
        lambda: pz.describe_schema(schemaArn=schema_arn),
        "the schema",
    ))
    _arn_partition(ctx, schema_arn, "personalize", f"schema/{schema_name}", "the schema ARN")

    group_name = ctx.unique_name("sim2real-madg-")
    group_arn = pz.create_dataset_group(name=group_name, tags=_SIM_TAG)["datasetGroupArn"]
    drop_group = (
        lambda: pz.delete_dataset_group(datasetGroupArn=group_arn),
        lambda: pz.describe_dataset_group(datasetGroupArn=group_arn),
        "the dataset group",
    )
    ctx.on_cleanup(_remove(*drop_group))
    partition = _arn_partition(
        ctx, group_arn, "personalize", f"dataset-group/{group_name}", "the dataset group ARN"
    )
    _settle(ctx, lambda: pz.describe_dataset_group(datasetGroupArn=group_arn)["datasetGroup"],
            "ACTIVE", "the dataset group")

    dataset_arn = pz.create_dataset(
        name=ctx.unique_name("sim2real-mads-"),
        datasetGroupArn=group_arn,
        schemaArn=schema_arn,
        datasetType="Interactions",
        tags=_SIM_TAG,
    )["datasetArn"]
    drop_dataset = (
        lambda: pz.delete_dataset(datasetArn=dataset_arn),
        lambda: pz.describe_dataset(datasetArn=dataset_arn),
        "the interactions dataset",
    )
    ctx.on_cleanup(_remove(*drop_dataset))
    _arn_partition(
        ctx, dataset_arn, "personalize", f"dataset/{group_name}/INTERACTIONS", "the dataset ARN"
    )
    _settle(ctx, lambda: pz.describe_dataset(datasetArn=dataset_arn)["dataset"],
            "ACTIVE", "the interactions dataset")

    name = ctx.unique_name("sim2real-ma-")
    expected_arn = (
        f"arn:{partition}:personalize:{ctx.region}:{ctx.account}:metric-attribution/{name}"
    )
    # Registered before the refused call, so an accepted request does not leave an attribution.
    drop_attribution = (
        lambda: pz.delete_metric_attribution(metricAttributionArn=expected_arn),
        lambda: pz.describe_metric_attribution(metricAttributionArn=expected_arn),
        "the metric attribution",
    )
    ctx.on_cleanup(_remove(*drop_attribution))

    code, message = _refused(lambda: unchecked.create_metric_attribution(
        name=name, datasetGroupArn=group_arn, metrics=_METRICS, metricsOutputConfig={},
    ))
    assert code == "ValidationException", f"a role-less output config was refused with {code!r}"
    expected = (
        "1 validation error detected: Value at 'metricsOutputConfig.roleArn' "
        "failed to satisfy constraint: Member must not be null"
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    listed = pz.list_metric_attributions(datasetGroupArn=group_arn)["metricAttributions"]
    assert [m["name"] for m in listed] == [], (
        f"after the refused create the group lists attributions {[m['name'] for m in listed]!r}"
    )

    created = unchecked.create_metric_attribution(
        name=name, datasetGroupArn=group_arn, metrics=_METRICS,
        metricsOutputConfig={"roleArn": role_arn},
    )["metricAttributionArn"]
    assert created == expected_arn, f"the accepted create returned {created!r}, not {expected_arn!r}"

    attribution = _settle(
        ctx,
        lambda: pz.describe_metric_attribution(metricAttributionArn=created)["metricAttribution"],
        "ACTIVE",
        "the metric attribution",
    )
    assert attribution["metricsOutputConfig"]["roleArn"] == role_arn, (
        f"the attribution's output role reads {attribution['metricsOutputConfig']!r}"
    )
    listed = _listed_until(
        lambda: [m["metricAttributionArn"] for m in pz.list_metric_attributions(
            datasetGroupArn=group_arn)["metricAttributions"]],
        [created],
    )
    assert listed == [created], f"the group lists attributions {listed!r}, expected {[created]!r}"

    # Each delete waits for the one before it: a group with a dataset, or a dataset with an
    # attribution, refuses its delete.
    for step in (drop_attribution, drop_dataset, drop_group):
        left = ctx.time_left()
        cap = 150.0 if left is None else max(20.0, min(150.0, left - 70.0))
        _remove(*step, wait_s=cap)()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
