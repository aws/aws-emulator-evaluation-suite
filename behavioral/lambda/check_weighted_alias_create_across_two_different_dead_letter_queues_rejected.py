"""weighted-alias-create-across-two-different-dead-letter-queues-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "weighted-alias-create-across-two-different-dead-letter-queues-rejected"
GROUP = "aliases"
SERVICES = ["lambda"]

_SOURCE = (
    "import os\n"
    "def handler(event, context):\n"
    "    return {'build': os.environ['BUILD']}\n"
)
_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _SOURCE)
    return buf.getvalue()


def _failure(fn):
    """(code, message, http status) of the ClientError ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _make_queue(ctx, sqs, prefix: str) -> str:
    """A tagged queue whose delete is registered at once; returns its ARN."""
    url = sqs.create_queue(QueueName=ctx.unique_name(prefix), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]


def _new_function(lam, name: str, role_arn: str, dead_letter_arn: str) -> str:
    """CreateFunction, retried while the new role and its queue grant propagate."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": _package()}, Timeout=10,
                Environment={"Variables": {"BUILD": "first"}},
                DeadLetterConfig={"TargetArn": dead_letter_arn}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _version_with(lam, name: str, build: str, dead_letter_arn: str) -> str:
    """Publish a version whose BUILD and dead-letter queue are the given ones."""
    lam.update_function_configuration(
        FunctionName=name, Environment={"Variables": {"BUILD": build}},
        DeadLetterConfig={"TargetArn": dead_letter_arn},
    )
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    return lam.publish_version(FunctionName=name)["Version"]


def _call(lam, name: str, qualifier: str):
    """(ExecutedVersion, build) of one synchronous invoke of ``qualifier``."""
    resp = lam.invoke(FunctionName=name, Qualifier=qualifier, Payload=b"{}")
    body = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke of {qualifier!r} returned {resp['StatusCode']!r} "
        f"{resp.get('FunctionError')!r} {body[:300]!r}"
    )
    return resp["ExecutedVersion"], json.loads(body)["build"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateAlias refuses a weighted pair of versions whose dead-letter queues are two different
    queues and creates no alias, while the same pair sharing one queue is created and splits traffic.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuring-alias-routing.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-dlqpair-")
    role = ctx.unique_name("sim2real-dlqpair-role-")

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    first_dlq = _make_queue(ctx, sqs, "sim2real-dlqpair-one-")
    second_dlq = _make_queue(ctx, sqs, "sim2real-dlqpair-two-")
    iam.put_role_policy(RoleName=role, PolicyName="send-to-dlqs", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage",
                       "Resource": [first_dlq, second_dlq]}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="send-to-dlqs"), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _new_function(lam, fn, role_arn, first_dlq)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    base = lam.publish_version(FunctionName=fn)["Version"]
    same_queue = _version_with(lam, fn, "second", first_dlq)
    other_queue = _version_with(lam, fn, "third", second_dlq)
    published = lam.get_function_configuration(FunctionName=fn, Qualifier=other_queue)
    assert published["DeadLetterConfig"]["TargetArn"] == second_dlq, (
        f"version {other_queue} dead-letter config is {published.get('DeadLetterConfig')!r}"
    )

    code, message, status = _failure(lambda: lam.create_alias(
        FunctionName=fn, Name="split", FunctionVersion=base,
        RoutingConfig={"AdditionalVersionWeights": {other_queue: 0.5}}))
    assert (code, status, message) == (
        "InvalidParameterValueException", 400,
        "Specified versions must be configured with the same DLQ target",
    ), f"CreateAlias over {base} and {other_queue} gave {(code, status, message)!r}"

    code, message, status = _failure(lambda: lam.get_alias(FunctionName=fn, Name="split"))
    assert (code, status) == ("ResourceNotFoundException", 404), (
        f"the refused alias must not exist; GetAlias gave {(code, status, message)!r}"
    )
    assert message.startswith("Cannot find alias arn:") and message.endswith(":split"), (
        f"GetAlias of the refused alias gave message {message!r}"
    )

    lam.create_alias(FunctionName=fn, Name="split", FunctionVersion=base,
                     RoutingConfig={"AdditionalVersionWeights": {same_queue: 0.5}})
    made = lam.get_alias(FunctionName=fn, Name="split")
    assert (made["FunctionVersion"], made["RoutingConfig"]["AdditionalVersionWeights"]) == (
        base, {same_queue: 0.5}), f"the alias over one shared queue reads back as {made!r}"

    builds = {base: "first", same_queue: "second"}
    runs = set()
    for _ in range(20):
        runs.add(_call(lam, fn, "split"))
        if len(runs) == 2:
            break
        time.sleep(1)
    assert runs == {(v, b) for v, b in builds.items()}, (
        f"20 invokes of the 50/50 alias over {base} and {same_queue} ran {sorted(runs)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
