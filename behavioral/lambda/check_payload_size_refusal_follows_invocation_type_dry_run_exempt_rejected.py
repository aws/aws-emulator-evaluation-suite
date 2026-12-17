"""payload-size-refusal-follows-invocation-type-dry-run-exempt-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "payload-size-refusal-follows-invocation-type-dry-run-exempt-rejected"
GROUP = "invoke_payload_limits"
SERVICES = ["lambda"]

_SYNC_LIMIT = 6 * 1024 * 1024
_ASYNC_LIMIT = 1024 * 1024
_HANDLER = (
    "def handler(event, context):\n"
    "    return {'chars': len(event) if isinstance(event, str) else -1}\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_UNASSUMABLE = "The role defined for the function cannot be assumed by Lambda."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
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


def _json_string_of(total: int) -> bytes:
    """A JSON string literal exactly ``total`` bytes long."""
    body = b'"' + b"q" * (total - 2) + b'"'
    assert len(body) == total, f"built {len(body)} bytes, wanted {total}"
    return body


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


def _new_function(lam, name: str, role_arn: str) -> None:
    """CreateFunction, retried a bounded number of times while the new role propagates."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="app.handler",
                Role=role_arn, Code={"ZipFile": buf.getvalue()}, MemorySize=256, Timeout=30,
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err.get("Message") != _UNASSUMABLE:
                raise
            assert attempt < 9, f"the new role never became assumable: {err!r}"
            time.sleep(min(2 ** attempt, 15))


def _until_active(lam, name: str, budget_s: float = 180.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg["State"] == "Active":
            return
        assert cfg["State"] != "Failed", f"{name} failed: {cfg.get('StateReason')!r}"
        assert time.monotonic() < deadline, f"{name} still {cfg['State']!r} after {budget_s}s"
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A body one byte over 6 MB is refused by RequestResponse and Event invokes, each naming its
    own invocation type and limit, while a DryRun of the same body still answers 204 and bodies
    at each type's limit are accepted.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_Invoke.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-dryrun-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-dryrun-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _new_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _until_active(lam, fn)

    at_limit = _json_string_of(_SYNC_LIMIT)
    over_limit = _json_string_of(_SYNC_LIMIT + 1)

    # DryRun validates the request but does not apply the synchronous body limit.
    for body in (b'"tiny"', over_limit):
        dry = lam.invoke(FunctionName=fn, InvocationType="DryRun", Payload=body)
        assert dry["StatusCode"] == 204, (
            f"a {len(body)}-byte DryRun answered {dry['StatusCode']!r}, not 204"
        )

    got = _refusal(lambda: lam.invoke(FunctionName=fn, InvocationType="RequestResponse",
                                      Payload=over_limit))
    want = (
        "RequestEntityTooLargeException",
        f"{_SYNC_LIMIT + 1} byte payload is too large for the RequestResponse invocation type "
        f"(limit {_SYNC_LIMIT} bytes)",
    )
    assert got == want, f"a {_SYNC_LIMIT + 1}-byte sync invoke was answered {got!r}, expected {want!r}"

    # An Event body exactly at its own limit is queued.
    queued = lam.invoke(FunctionName=fn, InvocationType="Event",
                        Payload=_json_string_of(_ASYNC_LIMIT))
    assert queued["StatusCode"] == 202, (
        f"a {_ASYNC_LIMIT}-byte Event invoke answered {queued['StatusCode']!r}, not 202"
    )

    got = _refusal(lambda: lam.invoke(FunctionName=fn, InvocationType="Event",
                                      Payload=over_limit))
    want = (
        "RequestEntityTooLargeException",
        f"{_SYNC_LIMIT + 1} byte payload is too large for the Event invocation type "
        f"(limit {_ASYNC_LIMIT} bytes)",
    )
    assert got == want, f"a {_SYNC_LIMIT + 1}-byte Event invoke was answered {got!r}, expected {want!r}"

    # The legal neighbour of the refused body runs, and the handler sees every character of it.
    ran = lam.invoke(FunctionName=fn, InvocationType="RequestResponse", Payload=at_limit)
    assert ran["StatusCode"] == 200, f"the at-limit sync invoke answered {ran['StatusCode']!r}"
    assert "FunctionError" not in ran, f"the at-limit sync invoke failed: {ran['FunctionError']!r}"
    seen = json.loads(ran["Payload"].read())
    assert seen == {"chars": _SYNC_LIMIT - 2}, f"the handler reported {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
