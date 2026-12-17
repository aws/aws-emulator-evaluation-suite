"""nodejs26-temporal-plain-date-impossible-day-rejected-constrain-clamps."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs26-temporal-plain-date-impossible-day-rejected-constrain-clamps"
GROUP = "runtime"
SERVICES = ["lambda"]

_ASSUME_REFUSED = "The role defined for the function cannot be assumed by Lambda."
_STRING_REFUSAL = "Temporal error: Parsed day value not in a valid range."
_FIELDS_REFUSAL = "Temporal error: day value is not in a valid range."

_MODULE = """
const attempt = (build) => {
  try {
    return { value: build().toString() };
  } catch (err) {
    return { name: err.constructor.name, message: err.message };
  }
};

export const handler = async () => ({
  fromString: attempt(() => Temporal.PlainDate.from("2026-02-30")),
  fromFieldsReject: attempt(() =>
    Temporal.PlainDate.from({ year: 2026, month: 2, day: 30 }, { overflow: "reject" })),
  fromFieldsDefault: attempt(() => Temporal.PlainDate.from({ year: 2026, month: 2, day: 30 })),
  lastDayPlusOne: attempt(() => Temporal.PlainDate.from("2026-02-28").add({ days: 1 })),
});
"""


def _budget_s(ctx, want: float) -> float:
    """``want`` seconds, cut to what the runner leaves this check, never below 10 s."""
    left = ctx.time_left()
    if left is None:
        return want
    return max(10.0, min(want, left - 30.0))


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


def _clear_log_group(logs, name: str, budget_s: float) -> None:
    """Delete log group ``name``, re-reading until three reads in a row miss it."""
    deadline = time.monotonic() + budget_s
    misses = 0
    while misses < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            misses = 0
            _teardown(lambda: logs.delete_log_group(logGroupName=name),
                      "ResourceNotFoundException")()
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept coming back for {budget_s:.0f}s")
            time.sleep(2)


def _retire_function(lam, name: str, budget_s: float) -> None:
    """Delete the function; return once GetFunction reports it missing."""
    _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")()
    deadline = time.monotonic() + budget_s
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name} readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _archive(source: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.mjs", source)
    return out.getvalue()


def _lambda_role(ctx) -> str:
    """A role for Lambda to assume with no permissions; the handler touches no AWS API."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-pdate-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert arn.endswith(f":role/{name}"), f"CreateRole gave an ARN of shape {arn!r}"
    return arn


def _create_function(lam, name: str, role_arn: str) -> None:
    """CreateFunction with a bounded backoff while the role is not yet assumable."""
    attempt = 0
    while True:
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="nodejs26.x",
                Handler="index.handler",
                Role=role_arn,
                Code={"ZipFile": _archive(_MODULE)},
                Timeout=10,
                MemorySize=256,
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or err["Message"] != _ASSUME_REFUSED or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 10))
            attempt += 1


def _ready(lam, name: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] == "Active":
            return
        assert conf["State"] == "Pending", (
            f"function became {conf['State']!r} rather than Active: {conf.get('StateReasonCode')!r}"
        )
        if time.monotonic() > deadline:
            raise AssertionError(f"function not Active after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On Node.js 26, Temporal.PlainDate refuses 30 February with a RangeError as a string and
    under overflow 'reject', while the default overflow clamps it to 28 February.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-nodejs.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    role_arn = _lambda_role(ctx)
    fn = ctx.unique_name("sim2real-pdate-fn-")
    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{fn}", _budget_s(ctx, 60)))
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(lambda: _retire_function(lam, fn, _budget_s(ctx, 60)))
    _ready(lam, fn, _budget_s(ctx, 120))

    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert resp["StatusCode"] == 200, f"Invoke StatusCode was {resp['StatusCode']!r}"
    assert "FunctionError" not in resp, (
        f"the invocation failed with {resp.get('FunctionError')!r}: {body!r}"
    )

    assert body["lastDayPlusOne"] == {"value": "2026-03-01"}, (
        f"the last day of February plus one day gave {body['lastDayPlusOne']!r}"
    )
    assert body["fromFieldsDefault"] == {"value": "2026-02-28"}, (
        f"day 30 of February under the default overflow gave {body['fromFieldsDefault']!r}"
    )
    assert body["fromString"] == {"name": "RangeError", "message": _STRING_REFUSAL}, (
        f"parsing the string for 30 February gave {body['fromString']!r}"
    )
    assert body["fromFieldsReject"] == {"name": "RangeError", "message": _FIELDS_REFUSAL}, (
        f"day 30 of February under overflow 'reject' gave {body['fromFieldsReject']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
