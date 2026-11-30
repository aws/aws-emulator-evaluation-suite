"""event-source-mapping-rejected-when-queue-visibility-below-function-timeout."""
from __future__ import annotations

import io
import json
import time
import zipfile

from behavioral_harness import tags

CHECK = "event-source-mapping-rejected-when-queue-visibility-below-function-timeout"
GROUP = "event-source-mapping"
SERVICES = ["ec2", "lambda", "s3", "sqs"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Lambda refuses to create an SQS event source mapping when the queue's visibility timeout is
    even one second short of the function's timeout, but accepts a queue whose visibility timeout
    exactly equals it: the enforced bound is >=, not a margin.
    """
    lam, sqs = ctx.client("lambda"), ctx.client("sqs")
    short_url = sqs.create_queue(
        tags={"sim2real": CHECK},
        QueueName=ctx.unique_name("sim2real-scn-short-"), Attributes={"VisibilityTimeout": "59"}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=short_url), "QueueDoesNotExist"))
    equal_url = sqs.create_queue(
        tags={"sim2real": CHECK},
        QueueName=ctx.unique_name("sim2real-scn-equal-"), Attributes={"VisibilityTimeout": "60"}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=equal_url), "QueueDoesNotExist"))
    short_arn = _queue_arn(ctx, short_url)
    equal_arn = _queue_arn(ctx, equal_url)

    role_arn = _lambda_role(ctx, [
        {"Effect": "Allow",
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"],
         "Resource": [short_arn, equal_arn]},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents",
                                       "logs:CreateLogGroup"], "Resource": "*"},
    ])
    # The function's own timeout (60 s) is held fixed; only the queue's visibility timeout moves,
    # one second below it for the refused queue and exactly equal to it for the control.
    name = _function(ctx, source=_NOOP, role_arn=role_arn, Timeout=60)

    code, message = _error(
        lambda: lam.create_event_source_mapping(
            EventSourceArn=short_arn, FunctionName=name, BatchSize=1
        )
    )
    assert code == "InvalidParameterValueException", (
        f"mapping a 59 s-visibility queue to a 60 s function returned {code!r}, expected "
        f"InvalidParameterValueException"
    )
    expected_message = (
        "Queue visibility timeout: 59 seconds is less than Function timeout: 60 seconds"
    )
    assert message == expected_message, f"expected the message {expected_message!r}, got {message!r}"

    # the effect is absent: no mapping exists for the refused queue
    assert _mappings_for(ctx, name) == [], (
        f"the refused create left mappings on {name!r}: {_mappings_for(ctx, name)!r}"
    )

    # positive control: the same call against a queue whose visibility timeout exactly EQUALS the
    # function's timeout is accepted and enables, pinning the boundary at >= rather than a margin.
    created = lam.create_event_source_mapping(
        EventSourceArn=equal_arn, FunctionName=name, BatchSize=1
    )
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_event_source_mapping(UUID=created["UUID"]), "ResourceNotFoundException"
    ))
    enabled = _poll(
        lambda: lam.get_event_source_mapping(UUID=created["UUID"]),
        lambda m: m["State"] in ("Enabled", "Disabled"),
        timeout_s=180.0, description=f"mapping {created['UUID']} reached a terminal state",
    )
    assert enabled["State"] == "Enabled", (
        f"the control mapping reached {enabled['State']!r} "
        f"({enabled.get('StateTransitionReason')!r}); if it had also been refused the assertion above "
        f"would be about permissions or the function, not about the visibility timeout"
    )
    assert enabled["EventSourceArn"] == equal_arn, (
        f"the control mapping names {enabled['EventSourceArn']!r}, created against {equal_arn!r}"
    )
    assert [m["EventSourceArn"] for m in _mappings_for(ctx, name)] == [equal_arn], (
        f"the function's mappings are {_mappings_for(ctx, name)!r}, expected only the control"
    )


_NOOP = """def handler(event, context):
    return {"ok": True}
"""


def _queue_arn(ctx, queue_url: str) -> str:
    return ctx.client("sqs").get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]


def _mappings_for(ctx, function_name: str) -> list[dict]:
    """PAGINATED mappings for *function_name*."""
    found: list[dict] = []
    for page in ctx.client("lambda").get_paginator("list_event_source_mappings").paginate(
        FunctionName=function_name
    ):
        found.extend(page["EventSourceMappings"])
    return found


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. Raises when the call SUCCEEDS, which is the strongest possible
    signal and must not read like a code mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it")


def _teardown(undo, *not_found: str):
    """Run undo(); only *not_found codes mean the resource is already gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(probe, predicate, *, timeout_s=300.0, interval_s=3.0, description="condition",
          allow_timeout=False):
    """Poll to *predicate*. With allow_timeout the last observation is RETURNED on timeout instead of
    raising, which is what an ABSENCE assertion needs: the caller asserts on the value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    if allow_timeout:
        return last
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


_LAMBDA_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)


def _lambda_role(ctx, statements: list) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-scn-fnrole-")
    arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def _cleanup() -> None:
        _teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="inline"),
                  "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity")()

    ctx.on_cleanup(_cleanup)
    iam.put_role_policy(
        RoleName=role_name, PolicyName="inline",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    return arn


def _zipped(source: str) -> bytes:
    """The handler as a deployment package built in memory, not an S3 asset: a referenced
    Code.S3Bucket would point at a bootstrap bucket that does not exist, failing with a NoSuchKey
    that reads exactly like a fidelity gap.
    """
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        info = zipfile.ZipInfo("index.py")
        info.external_attr = 0o644 << 16
        archive.writestr(info, source)
    return buffer.getvalue()


def _function(ctx, *, source: str, role_arn: str, **kwargs) -> str:
    """CreateFunction with the bounded retry a fresh IAM role needs, then polled out of Pending.

    A role that has just been created is not immediately assumable by Lambda and the create fails
    InvalidParameterValueException. IAM exposes no condition reporting that a role has become effective,
    so a bounded retry at FIRST USE is what makes this correct; CloudFormation hides the same wait
    inside its resource handler and a carve inherits none of it. Measured: two retries were needed.
    """
    from botocore.exceptions import ClientError

    lam = ctx.client("lambda")
    name = kwargs.pop("FunctionName", None) or ctx.unique_name("sim2real-scn-fn-")
    ctx.on_cleanup(lambda: _drop_function(ctx, name))
    deadline = time.monotonic() + 180.0
    last = None
    while True:
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zipped(source)}, Tags={"sim2real": CHECK}, **kwargs,
            )
            break
        except ClientError as exc:
            last = exc
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"CreateFunction still refused after 180s of role propagation: {last}"
                ) from exc
            time.sleep(5)
    config = _poll(
        lambda: lam.get_function_configuration(FunctionName=name),
        lambda c: c["State"] != "Pending",
        timeout_s=300.0, description=f"function {name} left Pending",
    )
    assert config["State"] == "Active", (
        f"function {name} reached state {config['State']!r} ({config.get('StateReason')!r}), not Active"
    )
    return name


def _drop_function(ctx, name: str) -> None:
    """Delete the function AND the log group Lambda created for it.

    delete_function does not remove /aws/lambda/<name>, and a stream buffered by an invocation that
    already returned can flush after the delete and recreate the group — so this is a bounded LOOP, not
    a single delete.
    """
    _teardown(lambda: ctx.client("lambda").delete_function(FunctionName=name),
              "ResourceNotFoundException")()
    logs = ctx.client("logs")
    log_group = f"/aws/lambda/{name}"
    for _ in range(4):
        _teardown(lambda: logs.delete_log_group(logGroupName=log_group), "ResourceNotFoundException")()
        time.sleep(2)
        if not _log_group_present(ctx, log_group):
            return
    raise AssertionError(f"{log_group} kept reappearing after four deletes")


def _log_group_present(ctx, log_group: str) -> bool:
    for page in ctx.client("logs").get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=log_group
    ):
        if any(g["logGroupName"] == log_group for g in page["logGroups"]):
            return True
    return False


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
