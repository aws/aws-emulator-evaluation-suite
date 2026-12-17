"""weighted-alias-repoint-primary-to-a-version-without-the-dead-letter-queue-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "weighted-alias-repoint-primary-to-a-version-without-the-dead-letter-queue-rejected"
GROUP = "aliases"
SERVICES = ["lambda"]

_CODE = (
    "import os\n"
    "def handler(event, context):\n"
    "    return {'release': os.environ['RELEASE']}\n"
)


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


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fn.py", _CODE)
    return buf.getvalue()


def _rejection(fn):
    """(code, message, http status) of the ClientError ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the call to be refused; it returned {result!r}")


def _release(lam, name: str, label: str, dlq_arn: str) -> str:
    """Set RELEASE and the dead-letter target on $LATEST, then publish it as a version."""
    lam.update_function_configuration(
        FunctionName=name, Environment={"Variables": {"RELEASE": label}},
        DeadLetterConfig={"TargetArn": dlq_arn},
    )
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    return lam.publish_version(FunctionName=name)["Version"]


def _ran(lam, name: str) -> tuple:
    """(ExecutedVersion, release) of one synchronous invoke of the 'prod' alias."""
    resp = lam.invoke(FunctionName=name, Qualifier="prod", Payload=b"{}")
    raw = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke of 'prod' failed: {resp.get('FunctionError')!r} {raw[:300]!r}"
    )
    return resp["ExecutedVersion"], json.loads(raw)["release"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Repointing a weighted alias's primary version to one without the additional version's
    dead-letter queue is refused and the alias keeps its pair; repointing with routing cleared works.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuring-alias-routing.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-dlqrepoint-")
    role = ctx.unique_name("sim2real-dlqrepoint-role-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-dlqrepoint-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    dlq = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    iam.put_role_policy(RoleName=role, PolicyName="dlq", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": dlq}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="dlq"),
                             "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="fn.handler",
                Code={"ZipFile": _bundle()}, Timeout=10,
                Environment={"Variables": {"RELEASE": "r1"}},
                DeadLetterConfig={"TargetArn": dlq}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role and its queue grant take a few seconds to become usable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    r1 = lam.publish_version(FunctionName=fn)["Version"]
    r2 = _release(lam, fn, "r2", dlq)
    r3 = _release(lam, fn, "r3", "")

    lam.create_alias(FunctionName=fn, Name="prod", FunctionVersion=r1,
                     RoutingConfig={"AdditionalVersionWeights": {r2: 0.5}})

    code, message, status = _rejection(lambda: lam.update_alias(
        FunctionName=fn, Name="prod", FunctionVersion=r3))
    assert (code, status, message) == (
        "InvalidParameterValueException", 400,
        "Specified versions must be configured with the same DLQ target",
    ), f"repointing 'prod' from {r1} to {r3} beside {r2} gave {(code, status, message)!r}"

    kept = lam.get_alias(FunctionName=fn, Name="prod")
    assert (kept["FunctionVersion"], kept["RoutingConfig"]["AdditionalVersionWeights"]) == (
        r1, {r2: 0.5}), f"after the refused repoint 'prod' reads {kept!r}"
    runs = {_ran(lam, fn) for _ in range(8)}
    assert runs <= {(r1, "r1"), (r2, "r2")}, f"'prod' ran outside {r1}/{r2}: {sorted(runs)!r}"

    lam.update_alias(FunctionName=fn, Name="prod", FunctionVersion=r3, RoutingConfig={})
    moved = lam.get_alias(FunctionName=fn, Name="prod")
    assert moved["FunctionVersion"] == r3 and not (moved.get("RoutingConfig") or {}).get(
        "AdditionalVersionWeights"), f"the repoint with routing cleared reads {moved!r}"
    # The repoint reaches every invoke host shortly after UpdateAlias returns: poll to convergence.
    streak, tail = 0, []
    for _ in range(30):
        tail = (tail + [_ran(lam, fn)])[-6:]
        streak = streak + 1 if tail[-1] == (r3, "r3") else 0
        if streak == 4:
            break
        time.sleep(1)
    assert streak == 4, f"'prod' repointed to {r3} alone never settled there; last runs {tail!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
