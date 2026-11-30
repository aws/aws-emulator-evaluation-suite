"""create-function-rejects-tag-value-over-256-chars."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-function-rejects-tag-value-over-256-chars'
GROUP = 'tagging'
SERVICES = ['lambda']

_SOURCE = (
    "import json\n"
    "def main(event, context):\n"
    "    return {'echo': event.get('probe')}\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_ASSUME_PENDING = "The role defined for the function cannot be assumed by Lambda."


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _drop_function(lam, name: str) -> None:
    """Delete the function and wait until a read reports it gone, so its role outlives it."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for attempt in range(10):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"function {name} still readable after its delete")


def _create_when_role_ready(lam, **request):
    """CreateFunction, retried only while the new execution role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err["Message"] != _ASSUME_PENDING:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A function tag value may hold 0 to 256 characters: CreateFunction stores both bounds as
    sent, and a 257-character value refuses the whole create so no function exists.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-tagv-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    kept = ctx.unique_name("sim2real-tagv-ok-")
    refused = ctx.unique_name("sim2real-tagv-long-")
    common = {
        "Runtime": "python3.13", "Handler": "app.main", "Role": role_arn,
        "Code": {"ZipFile": _archive()}, "MemorySize": 128, "Timeout": 10,
    }
    widest = "w" * 256
    accepted = {"sim2real": CHECK, "edge-widest": widest, "edge-blank": ""}

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{kept}"))
    created = _create_when_role_ready(lam, FunctionName=kept, Tags=accepted, **common)
    ctx.on_cleanup(lambda: _drop_function(lam, kept))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=kept, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    ctx.on_cleanup(lambda: _drop_function(lam, refused))
    # one tag only, so the map AWS echoes in its message has a single rendering
    over = {"edge-widest": widest + "w"}
    code, message = _error(lambda: lam.create_function(FunctionName=refused, Tags=over, **common))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '{{edge-widest={widest}w}}' at 'tags' failed to "
        "satisfy constraint: Map value must satisfy constraint: [Member must have length less "
        "than or equal to 256, Member must have length greater than or equal to 0, Member must "
        "satisfy regular expression pattern: ([\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*), Member must "
        "not be null]",
    ), f"a 257-character tag value was refused with {code!r}: {message!r}"

    gone = _error(lambda: lam.get_function(FunctionName=refused))
    assert gone == (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{refused}",
    ), f"the refused create left something readable: {gone!r}"

    stored = lam.list_tags(Resource=created["FunctionArn"])["Tags"]
    assert stored == accepted, (
        f"ListTags returned {len(stored)} tag(s) with value lengths "
        f"{ {k: len(v) for k, v in stored.items()} !r}, expected lengths "
        f"{ {k: len(v) for k, v in accepted.items()} !r}"
    )
    out = lam.invoke(FunctionName=kept, Payload=json.dumps({"probe": "tagged"}).encode())
    body = json.loads(out["Payload"].read())
    assert body == {"echo": "tagged"}, f"the tagged function answered {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
