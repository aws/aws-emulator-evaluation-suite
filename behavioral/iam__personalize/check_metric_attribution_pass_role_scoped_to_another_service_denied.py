"""metric-attribution-pass-role-scoped-to-another-service-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-attribution-pass-role-scoped-to-another-service-denied"
GROUP = "overly-permissive"
SERVICES = ["iam", "personalize"]

_EVENTS_SCHEMA = json.dumps({
    "type": "record", "name": "Interactions",
    "namespace": "com.amazonaws.personalize.schema", "version": "1.0",
    "fields": [
        {"name": "USER_ID", "type": "string"},
        {"name": "ITEM_ID", "type": "string"},
        {"name": "EVENT_TYPE", "type": "string"},
        {"name": "TIMESTAMP", "type": "long"},
    ],
})


def _cap(ctx, seconds: float) -> float:
    """``seconds``, shortened when the check's budget is close to running out."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(seconds, left - 60.0))


def _undo(call, *absent: str):
    """A cleanup running ``call``; any error but the named not-found codes propagates."""

    def go() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _denial(call) -> tuple[str, str]:
    """``(code, message)`` ``call`` is refused with; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the request was accepted: {answer!r}")


def _status_reaches(read, want: str, budget_s: float) -> dict:
    """Poll ``read()`` until its status is ``want``; a FAILED status or the deadline raises."""
    stop = time.monotonic() + budget_s
    while True:
        item = read()
        if item["status"] == want:
            return item
        if "FAILED" in item["status"] or time.monotonic() > stop:
            raise AssertionError(f"status {item['status']!r} while waiting for {want!r}")
        time.sleep(2)


def _remove(delete, read, budget_s: float = 300.0):
    """A cleanup deleting a Personalize resource, then reading until it is not found."""

    def go() -> None:
        _undo(delete, "ResourceNotFoundException")()
        stop = time.monotonic() + budget_s
        while True:
            try:
                read()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > stop:
                raise AssertionError(f"still readable {budget_s:.0f}s after its delete")
            time.sleep(2)

    return go


def _until_permitted(call, attempts: int = 8):
    """Run ``call``, retrying AccessDenied while a new role or policy propagates through IAM."""
    for attempt in range(1, attempts + 1):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException") or (
                    attempt == attempts):
                raise
            time.sleep(min(2 ** attempt, 30))
    raise AssertionError("unreachable")


def _pass_output_to(iam, caller: str, role_arn: str, service: str) -> None:
    """Let ``caller`` pass ``role_arn`` only to ``service``, replacing any earlier grant."""
    iam.put_role_policy(RoleName=caller, PolicyName="pass-output", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "iam:PassRole", "Resource": role_arn,
            "Condition": {"StringEquals": {"iam:PassedToService": service}}}]}))


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A caller whose iam:PassRole on the output role holds only for another service (an
    iam:PassedToService condition) is denied CreateMetricAttribution and no attribution is made;
    rescoping the condition to Personalize makes the identical request succeed.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/aws-personalize-set-up-permissions.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    pz = ctx.client("personalize")
    label = [{"tagKey": "sim2real", "tagValue": CHECK}]
    iam_tag = [{"Key": "sim2real", "Value": CHECK}]

    output_name = ctx.unique_name("sim2real-xsvc-prsvc-out-")
    output_arn = iam.create_role(
        RoleName=output_name, Tags=iam_tag,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "personalize.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda n=output_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(output_name)}",
                        output_arn), f"CreateRole answered {output_arn!r}"
    partition = output_arn.split(":")[1]
    iam.put_role_policy(RoleName=output_name, PolicyName="publish", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"}]}))
    ctx.on_cleanup(_undo(
        lambda n=output_name: iam.delete_role_policy(RoleName=n, PolicyName="publish"),
        "NoSuchEntity"))

    caller_name = ctx.unique_name("sim2real-xsvc-prsvc-caller-")
    caller_arn = iam.create_role(
        RoleName=caller_name, Tags=iam_tag,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda n=caller_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=caller_name, PolicyName="attribution", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["personalize:CreateMetricAttribution",
                       "personalize:DescribeMetricAttribution",
                       "personalize:ListMetricAttributions"],
            "Resource": "*"}]}))
    ctx.on_cleanup(_undo(
        lambda n=caller_name: iam.delete_role_policy(RoleName=n, PolicyName="attribution"),
        "NoSuchEntity"))
    _pass_output_to(iam, caller_name, output_arn, "lambda.amazonaws.com")
    ctx.on_cleanup(_undo(
        lambda n=caller_name: iam.delete_role_policy(RoleName=n, PolicyName="pass-output"),
        "NoSuchEntity"))

    group_name = ctx.unique_name("sim2real-xsvc-prsvc-")
    group_arn = pz.create_dataset_group(name=group_name, tags=label)["datasetGroupArn"]
    ctx.on_cleanup(_remove(
        lambda a=group_arn: pz.delete_dataset_group(datasetGroupArn=a),
        lambda a=group_arn: pz.describe_dataset_group(datasetGroupArn=a)))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:personalize:{ctx.region}:{ctx.account}:"
        rf"dataset-group/{re.escape(group_name)}", group_arn), (
        f"CreateDatasetGroup answered {group_arn!r}")
    _status_reaches(lambda: pz.describe_dataset_group(datasetGroupArn=group_arn)["datasetGroup"],
                    "ACTIVE", _cap(ctx, 300))
    schema_name = ctx.unique_name("sim2real-xsvc-prsvc-")
    schema_arn = pz.create_schema(name=schema_name, schema=_EVENTS_SCHEMA)["schemaArn"]
    ctx.on_cleanup(_undo(lambda a=schema_arn: pz.delete_schema(schemaArn=a),
                         "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:personalize:{ctx.region}:{ctx.account}:schema/{re.escape(schema_name)}",
        schema_arn), f"CreateSchema answered {schema_arn!r}"
    dataset_arn = pz.create_dataset(
        name=ctx.unique_name("sim2real-xsvc-prsvc-"), datasetGroupArn=group_arn,
        schemaArn=schema_arn, datasetType="Interactions", tags=label)["datasetArn"]
    ctx.on_cleanup(_remove(
        lambda a=dataset_arn: pz.delete_dataset(datasetArn=a),
        lambda a=dataset_arn: pz.describe_dataset(datasetArn=a)))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:personalize:{ctx.region}:{ctx.account}:dataset/"
        rf"{re.escape(group_name)}/INTERACTIONS", dataset_arn), (
        f"CreateDataset answered {dataset_arn!r}")
    _status_reaches(lambda: pz.describe_dataset(datasetArn=dataset_arn)["dataset"],
                    "ACTIVE", _cap(ctx, 300))

    session = ctx.unique_name("attr-")
    creds = _until_permitted(lambda: sts.assume_role(
        RoleArn=caller_arn, RoleSessionName=session)["Credentials"])
    limited = ctx.client("personalize", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    # The caller's Personalize permissions are in effect before the PassRole scope is probed.
    _until_permitted(lambda: limited.list_metric_attributions(datasetGroupArn=group_arn))

    name = ctx.unique_name("sim2real-xsvc-prsvc-")
    attribution_arn = group_arn.split(":dataset-group/")[0] + f":metric-attribution/{name}"
    # Registered before the first request, so an accepted one is still deleted.
    ctx.on_cleanup(_remove(
        lambda a=attribution_arn: pz.delete_metric_attribution(metricAttributionArn=a),
        lambda a=attribution_arn: pz.describe_metric_attribution(metricAttributionArn=a)))

    def create() -> dict:
        return limited.create_metric_attribution(
            name=name, datasetGroupArn=group_arn, metricsOutputConfig={"roleArn": output_arn},
            metrics=[{"eventType": "watch", "metricName": "watches",
                      "expression": "SAMPLECOUNT()"}])

    caller = f"arn:{partition}:sts::{ctx.account}:assumed-role/{caller_name}/{session}"
    denied = (
        "AccessDeniedException",
        f"User: {caller} is not authorized to perform: iam:PassRole on resource: {output_arn} "
        "because no identity-based policy allows the iam:PassRole action",
    )
    got = _denial(create)
    assert got == denied, f"a caller allowed to pass the role only to another service was answered {got!r}, expected {denied!r}"
    listed = [m["name"] for m in pz.list_metric_attributions(
        datasetGroupArn=group_arn).get("metricAttributions", [])]
    assert name not in listed, f"the denied request still made an attribution: {listed!r}"

    _pass_output_to(iam, caller_name, output_arn, "personalize.amazonaws.com")

    made = _until_permitted(create)
    assert made["metricAttributionArn"] == attribution_arn, (
        f"CreateMetricAttribution answered {made['metricAttributionArn']!r}, "
        f"expected {attribution_arn!r}")
    active = _status_reaches(
        lambda: pz.describe_metric_attribution(
            metricAttributionArn=attribution_arn)["metricAttribution"],
        "ACTIVE", _cap(ctx, 600))
    assert active.get("metricsOutputConfig") == {"roleArn": output_arn}, (
        f"the attribution reads its output back as {active.get('metricsOutputConfig')!r}")
    listed = [m["name"] for m in pz.list_metric_attributions(
        datasetGroupArn=group_arn).get("metricAttributions", [])]
    assert listed == [name], f"the dataset group lists attributions {listed!r}, expected [{name!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
