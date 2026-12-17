"""weighted-alias-update-across-a-dead-letter-queue-and-none-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "weighted-alias-update-across-a-dead-letter-queue-and-none-rejected"
GROUP = "aliases"
SERVICES = ["lambda"]

_HANDLER = (
    "import os\n"
    "def handler(event, context):\n"
    "    return {'marker': os.environ['MARKER']}\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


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


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    return buf.getvalue()


def _refusal(fn):
    """(code, message, http status) of the ClientError ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _create_function(lam, name: str, role_arn: str, queue_arn: str):
    """CreateFunction, retried while the new role's trust or queue grant is still propagating."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip()}, Timeout=10, Environment={"Variables": {"MARKER": "a"}},
                DeadLetterConfig={"TargetArn": queue_arn}, Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _publish(lam, name: str, marker: str, dead_letter_arn: str) -> str:
    lam.update_function_configuration(
        FunctionName=name, Environment={"Variables": {"MARKER": marker}},
        DeadLetterConfig={"TargetArn": dead_letter_arn},
    )
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    return lam.publish_version(FunctionName=name)["Version"]


def _invoke(lam, name: str, alias: str):
    """(executed version, marker) of one synchronous invoke through ``alias``."""
    resp = lam.invoke(FunctionName=name, Qualifier=alias, Payload=b"{}")
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke through {alias!r} failed: {resp.get('FunctionError')!r} "
        f"{resp['Payload'].read()[:300]!r}"
    )
    return resp["ExecutedVersion"], json.loads(resp["Payload"].read())["marker"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A weighted alias joins two versions only when both carry the same dead-letter queue: a
    version without one is refused as the additional version, and the alias keeps routing as before.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuring-alias-routing.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-dlqalias-")
    role = ctx.unique_name("sim2real-dlqalias-role-")
    queue = ctx.unique_name("sim2real-dlqalias-q-")

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    queue_url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    iam.put_role_policy(RoleName=role, PolicyName="dead-letter-send", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="dead-letter-send"),
        "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(lam, fn, role_arn, queue_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    v1 = lam.publish_version(FunctionName=fn)["Version"]
    v2 = _publish(lam, fn, "b", queue_arn)
    v3 = _publish(lam, fn, "c", "")
    markers = {v1: "a", v2: "b", v3: "c"}
    cleared = lam.get_function_configuration(FunctionName=fn, Qualifier=v3)
    assert not cleared.get("DeadLetterConfig", {}).get("TargetArn"), (
        f"version {v3} still carries a dead-letter queue: {cleared.get('DeadLetterConfig')!r}"
    )

    lam.create_alias(FunctionName=fn, Name="live", FunctionVersion=v1)
    # Same queue on both versions: the legal neighbour of the refused pair.
    lam.update_alias(FunctionName=fn, Name="live",
                     RoutingConfig={"AdditionalVersionWeights": {v2: 0.5}})
    stored = lam.get_alias(FunctionName=fn, Name="live")
    assert stored["FunctionVersion"] == v1, f"alias points at {stored['FunctionVersion']!r}"
    assert stored["RoutingConfig"]["AdditionalVersionWeights"] == {v2: 0.5}, (
        f"alias routing reads back as {stored.get('RoutingConfig')!r}"
    )
    seen = set()
    for _ in range(20):
        seen.add(_invoke(lam, fn, "live"))
        if len(seen) == 2:
            break
        time.sleep(1)
    assert seen == {(v1, "a"), (v2, "b")}, (
        f"a 50/50 alias across {v1} and {v2} ran {sorted(seen)!r} in 20 invokes"
    )

    code, message, status = _refusal(lambda: lam.update_alias(
        FunctionName=fn, Name="live", RoutingConfig={"AdditionalVersionWeights": {v3: 0.5}}))
    expected = "Specified versions must be configured with the same DLQ target"
    assert (code, status, message) == ("InvalidParameterValueException", 400, expected), (
        f"routing {v1} (dead-letter queue) with {v3} (none) gave {(code, status, message)!r}"
    )

    after = lam.get_alias(FunctionName=fn, Name="live")
    assert after["FunctionVersion"] == v1 and after["RoutingConfig"][
        "AdditionalVersionWeights"] == {v2: 0.5}, (
        f"the refused update changed the alias to {after['FunctionVersion']!r} "
        f"{after.get('RoutingConfig')!r}"
    )
    strays = [run_ for run_ in (_invoke(lam, fn, "live") for _ in range(6))
              if run_[0] not in (v1, v2) or run_[1] != markers[run_[0]]]
    assert strays == [], f"invokes through 'live' ran outside {v1}/{v2}: {strays!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
