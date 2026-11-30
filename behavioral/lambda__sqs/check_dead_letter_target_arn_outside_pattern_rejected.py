"""dead-letter-target-arn-outside-pattern-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dead-letter-target-arn-outside-pattern-rejected"
GROUP = "dead-letter"
SERVICES = ["lambda", "sqs"]

_RUNTIME = "python3.13"
_ARN_PATTERN = r"(arn:(aws[a-zA-Z-]*)?:[a-z0-9-.]+:.*)|()"
_HANDLER_SRC = "def handler(event, context):\n    return {'ok': True}\n"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER_SRC)
    return buf.getvalue()


def _dead_letter_target(lam, fn: str):
    return lam.get_function_configuration(FunctionName=fn).get("DeadLetterConfig", {}).get("TargetArn")


def _make_role(ctx, iam, name: str) -> str:
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY), "NoSuchEntity"
    ))
    return arn


def _create_with_role_retry(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "cannot be assumed" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A dead-letter TargetArn that is no ARN is refused at create and at update, leaving no function
    and the configured queue in place, while a queue ARN the role may send to is accepted.
    """
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-ldlq-q-"), tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue",
    ))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-ldlq-role-")
    role_arn = _make_role(ctx, iam, role)
    send_policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="dead-letter-send", PolicyDocument=json.dumps(send_policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="dead-letter-send"), "NoSuchEntity",
    ))

    fn = ctx.unique_name("sim2real-ldlq-fn-")
    _create_with_role_retry(
        lam, FunctionName=fn, Runtime=_RUNTIME, Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _package()}, DeadLetterConfig={"TargetArn": queue_arn}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    assert _dead_letter_target(lam, fn) == queue_arn, (
        f"the accepted dead-letter queue did not read back: {_dead_letter_target(lam, fn)!r}"
    )

    bad = "dead-letter-queue"
    expected = (
        f"1 validation error detected: Value '{bad}' at 'deadLetterConfig.targetArn' failed to "
        f"satisfy constraint: Member must satisfy regular expression pattern: {_ARN_PATTERN}"
    )

    refused_fn = ctx.unique_name("sim2real-ldlq-bad-")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=refused_fn), "ResourceNotFoundException"))
    got = _refusal(lambda: lam.create_function(
        FunctionName=refused_fn, Runtime=_RUNTIME, Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _package()}, DeadLetterConfig={"TargetArn": bad}, Tags={"sim2real": CHECK},
    ))
    assert got == ("ValidationException", expected), (
        f"CreateFunction with TargetArn {bad!r} gave {got!r}, expected ValidationException {expected!r}"
    )
    gone = _refusal(lambda: lam.get_function(FunctionName=refused_fn))
    assert gone == (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{refused_fn}",
    ), f"the refused create left a readable function: {gone!r}"

    got = _refusal(lambda: lam.update_function_configuration(
        FunctionName=fn, DeadLetterConfig={"TargetArn": bad},
    ))
    assert got == ("ValidationException", expected), (
        f"UpdateFunctionConfiguration with TargetArn {bad!r} gave {got!r}, expected {expected!r}"
    )
    assert _dead_letter_target(lam, fn) == queue_arn, (
        f"a refused update changed the dead-letter target to {_dead_letter_target(lam, fn)!r}"
    )

    lam.update_function_configuration(FunctionName=fn, DeadLetterConfig={"TargetArn": ""})
    lam.get_waiter("function_updated_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    cleared = lam.get_function_configuration(FunctionName=fn).get("DeadLetterConfig")
    assert not (cleared or {}).get("TargetArn"), (
        f"an empty TargetArn, which the pattern admits, should clear the dead-letter target: {cleared!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
