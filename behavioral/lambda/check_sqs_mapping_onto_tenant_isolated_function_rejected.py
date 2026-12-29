"""sqs-mapping-onto-tenant-isolated-function-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqs-mapping-onto-tenant-isolated-function-rejected"
GROUP = "tenant-isolation"
SERVICES = ["lambda"]

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_POLL_POLICY = "queue-consumer"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_SOURCE = "def handler(event, context):\n    return {'records': len(event.get('Records', []))}\n"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped(pattern: str, value, what: str) -> str:
    """Return ``value`` once it matches the documented form ``pattern`` in full."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} does not have its documented form: {value!r}"
    )
    return value


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _left(ctx, cap: float, reserve: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - reserve))


def _remove_role(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=_POLL_POLICY)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _new_function(lam, name: str, role_arn: str, tag: str, **extra) -> str:
    """Create a Python function, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="app.handler", Role=role_arn,
                Code={"ZipFile": _package()}, Timeout=10, Tags={"sim2real": tag}, **extra,
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))  # IAM propagation of the new role
    raise AssertionError(f"role never became assumable for {name}")


def _until_active(lam, name: str, budget: float) -> None:
    deadline = time.monotonic() + budget
    while True:
        state = lam.get_function_configuration(FunctionName=name).get("State")
        if state == "Active":
            return
        assert state == "Pending", f"function {name} reached State {state!r}, expected Active"
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name} still {state!r} after {budget:.0f}s")
        time.sleep(2)


def _drop_mapping(lam, uuid: str, budget: float) -> None:
    """Delete one mapping and wait until a read no longer finds it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"mapping {uuid} still readable {budget:.0f}s after its delete")
        time.sleep(2)


def _mappings_on(lam, fn_arn: str) -> list[str]:
    pages = lam.get_paginator("list_event_source_mappings").paginate(FunctionName=fn_arn)
    return [m["UUID"] for page in pages for m in page["EventSourceMappings"]]


def _create_mapping(lam, queue_arn: str, fn: str):
    """Create a disabled SQS mapping; retry only while the role's queue grant is not yet seen."""
    for attempt in range(10):
        try:
            return lam.create_event_source_mapping(
                EventSourceArn=queue_arn, FunctionName=fn, Enabled=False, BatchSize=1,
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "permissions" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))  # IAM propagation of the inline queue grant
    raise AssertionError("the execution role's queue permissions never reached Lambda")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An SQS event source mapping onto a PER_TENANT function is refused, since a polled batch
    carries no tenant id, while the same mapping onto a twin without tenant isolation is created.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/tenant-isolation.html
    """
    lam, iam, sqs = ctx.client("lambda"), ctx.client("iam"), ctx.client("sqs")

    queue = ctx.unique_name("sim2real-tiesm-q-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    region, account = re.escape(ctx.region), re.escape(ctx.account)
    queue_arn = _shaped(
        rf"arn:[^:]+:sqs:{region}:{account}:{re.escape(queue)}",
        sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"].get(
            "QueueArn"),
        "QueueArn",
    )

    role = ctx.unique_name("sim2real-tiesm-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_ASSUME,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _remove_role(iam, r), "NoSuchEntity"))
    _shaped(rf"arn:[^:]+:iam::{account}:role/{re.escape(role)}", role_arn, "role Arn")
    iam.put_role_policy(RoleName=role, PolicyName=_POLL_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": queue_arn,
                       "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage",
                                  "sqs:GetQueueAttributes"]}],
    }))

    shared = ctx.unique_name("sim2real-tiesm-shared-")
    shared_arn = _new_function(lam, shared, role_arn, CHECK)
    ctx.on_cleanup(_teardown(lambda n=shared: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    _shaped(rf"arn:[^:]+:lambda:{region}:{account}:function:{re.escape(shared)}", shared_arn,
            "shared FunctionArn")
    isolated = ctx.unique_name("sim2real-tiesm-isolated-")
    isolated_arn = _new_function(lam, isolated, role_arn, CHECK,
                                 TenancyConfig={"TenantIsolationMode": "PER_TENANT"})
    ctx.on_cleanup(_teardown(lambda n=isolated: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    _shaped(rf"arn:[^:]+:lambda:{region}:{account}:function:{re.escape(isolated)}", isolated_arn,
            "isolated FunctionArn")
    _until_active(lam, shared, _left(ctx, 120.0, 150.0))
    _until_active(lam, isolated, _left(ctx, 120.0, 150.0))
    tenancy = lam.get_function_configuration(FunctionName=isolated).get("TenancyConfig")
    assert tenancy == {"TenantIsolationMode": "PER_TENANT"}, f"isolated twin TenancyConfig {tenancy!r}"

    # Positive control: the identical disabled mapping onto the shared twin is created.
    control = _create_mapping(lam, queue_arn, shared)
    ctx.on_cleanup(lambda u=control["UUID"]: _drop_mapping(lam, u, _left(ctx, 120.0, 30.0)))
    _shaped(_UUID, control["UUID"], "control mapping UUID")
    assert control["FunctionArn"] == shared_arn, f"control mapping targets {control['FunctionArn']!r}"
    assert control["EventSourceArn"] == queue_arn, (
        f"control mapping reads source {control['EventSourceArn']!r}"
    )

    refused = None
    try:
        created = lam.create_event_source_mapping(
            EventSourceArn=queue_arn, FunctionName=isolated, Enabled=False, BatchSize=1,
        )
    except ClientError as exc:
        refused = exc.response["Error"]
    else:
        ctx.on_cleanup(lambda u=created["UUID"]: _drop_mapping(lam, u, _left(ctx, 120.0, 30.0)))
        raise AssertionError(
            f"a mapping onto the PER_TENANT function was created in state {created.get('State')!r}"
        )
    got = (refused["Code"], refused["Message"])
    assert got == (
        "InvalidParameterValueException",
        "Event source is not supported for functions enabled with tenancy configuration.",
    ), f"refusal was {got!r}"

    # The refused mapping left nothing on the isolated function; the control's mapping stands.
    assert _mappings_on(lam, isolated_arn) == [], "a mapping is listed on the PER_TENANT function"
    assert control["UUID"] in _mappings_on(lam, shared_arn), "control mapping not listed on its twin"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
