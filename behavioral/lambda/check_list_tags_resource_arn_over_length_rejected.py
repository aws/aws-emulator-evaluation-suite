"""list-tags-resource-arn-over-length-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-resource-arn-over-length-rejected"
GROUP = "tagging"
SERVICES = ["lambda"]

_SOURCE = "def main(event, context):\n    return 'tagged'\n"
_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_ARN_LIMIT = 10000


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone_codes):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=5.0, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("entry.py", _SOURCE)
    return buf.getvalue()


def _exec_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-tagarn-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
             "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY), "NoSuchEntity"
    ))
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTags refuses a pattern-valid Resource ARN one character past its 10000-character bound
    with a ValidationException on the length, while the function's own ARN lists its tags."""
    lam = ctx.client("lambda")
    raw = ctx.client("lambda", config=Config(parameter_validation=False))
    logs = ctx.client("logs")

    role_arn = _exec_role(ctx)
    name = ctx.unique_name("sim2real-tagarn-fn-")
    tag_set = {"sim2real": CHECK, "tier": "bronze"}
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    # A role created moments ago is not yet assumable by Lambda: bounded retry with backoff.
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="entry.main",
                Code={"ZipFile": _package()},
                Timeout=10,
                Tags=tag_set,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))

    # Positive control: the function's own ARN returns exactly the tags it was created with.
    listed = lam.list_tags(Resource=fn_arn)["Tags"]
    assert listed == tag_set, f"ListTags on the function ARN returned {listed!r}"

    # Pad the ARN with a qualifier so it keeps the ARN pattern and breaks only the length bound.
    past_limit = f"{fn_arn}:{'q' * (_ARN_LIMIT - len(fn_arn))}"
    assert len(past_limit) == _ARN_LIMIT + 1, f"built an ARN of {len(past_limit)} characters"

    past = _refusal(lambda: raw.list_tags(Resource=past_limit))
    assert past == (
        "ValidationException",
        f"1 validation error detected: Value '{past_limit}' at 'resource' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_ARN_LIMIT}",
    ), f"a {_ARN_LIMIT + 1}-character ARN was answered {past[0]!r}: {past[1][:200]!r}"

    again = raw.list_tags(Resource=fn_arn)["Tags"]
    assert again == tag_set, f"after the refusals ListTags on the function ARN returned {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
