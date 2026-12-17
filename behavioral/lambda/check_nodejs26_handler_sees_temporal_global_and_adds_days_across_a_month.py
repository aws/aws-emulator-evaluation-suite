"""nodejs26-handler-sees-temporal-global-and-adds-days-across-a-month."""

from __future__ import annotations

import datetime
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs26-handler-sees-temporal-global-and-adds-days-across-a-month"
GROUP = "runtime"
SERVICES = ["lambda"]

_START = "2026-01-02"
_DAYS = 30
_ASSUME_REFUSED = "The role defined for the function cannot be assumed by Lambda."

# Temporal is read at module scope, so a runtime without it fails during init, not in the handler.
_MODULE = f"""
const loadedAt = Temporal.Now.instant();

export const handler = async () => ({{
  temporal: typeof Temporal,
  plainDate: typeof Temporal.PlainDate,
  shifted: Temporal.PlainDate.from("{_START}").add({{ days: {_DAYS} }}).toString(),
  loadedAtIsInstant: loadedAt instanceof Temporal.Instant,
  nodeMajor: process.versions.node.split(".")[0],
}});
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


def _purge_log_group(logs, name: str, budget_s: float) -> None:
    """Delete log group ``name`` until it stays unlisted for three reads in a row."""
    deadline = time.monotonic() + budget_s
    unlisted = 0
    while unlisted < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            unlisted = 0
            _teardown(lambda: logs.delete_log_group(logGroupName=name),
                      "ResourceNotFoundException")()
        else:
            unlisted += 1
        if unlisted < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} reappeared for {budget_s:.0f}s")
            time.sleep(2)


def _drop_function(lam, name: str, budget_s: float) -> None:
    """Delete the function and wait until a read no longer finds it."""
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
            raise AssertionError(f"function {name} still found {budget_s:.0f}s after delete")
        time.sleep(2)


def _bundle(source: str) -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.mjs", source)
    return data.getvalue()


def _assumable_role(ctx) -> str:
    """A permission-free role Lambda may assume; the module calls no AWS API."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-tmpl-role-")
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
    assert arn.endswith(f":role/{name}"), f"role ARN came back as {arn!r}"
    return arn


def _create_function(lam, name: str, role_arn: str) -> dict:
    """CreateFunction, retried with backoff until the fresh role can be assumed."""
    attempt = 0
    while True:
        try:
            return lam.create_function(
                FunctionName=name,
                Runtime="nodejs26.x",
                Handler="index.handler",
                Role=role_arn,
                Code={"ZipFile": _bundle(_MODULE)},
                Timeout=10,
                MemorySize=256,
                Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or err["Message"] != _ASSUME_REFUSED or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 10))
            attempt += 1


def _active(lam, name: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] == "Active":
            return conf
        assert conf["State"] == "Pending", (
            f"function reached {conf['State']!r} instead of Active: {conf.get('StateReasonCode')!r}"
        )
        if time.monotonic() > deadline:
            raise AssertionError(f"function still not Active after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The Node.js 26 runtime exposes the Temporal global to module code and handlers, and
    PlainDate arithmetic rolls 30 days from 2 January into the next month.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-nodejs.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    role_arn = _assumable_role(ctx)
    fn = ctx.unique_name("sim2real-tmpl-fn-")
    ctx.on_cleanup(lambda: _purge_log_group(logs, f"/aws/lambda/{fn}", _budget_s(ctx, 60)))
    created = _create_function(lam, fn, role_arn)
    ctx.on_cleanup(lambda: _drop_function(lam, fn, _budget_s(ctx, 60)))
    assert created["Runtime"] == "nodejs26.x", f"CreateFunction echoed {created['Runtime']!r}"
    conf = _active(lam, fn, _budget_s(ctx, 120))
    assert conf["Runtime"] == "nodejs26.x", f"the function reads back {conf['Runtime']!r}"

    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert resp["StatusCode"] == 200, f"Invoke StatusCode was {resp['StatusCode']!r}"
    assert "FunctionError" not in resp, (
        f"the invocation failed with {resp.get('FunctionError')!r}: {body!r}"
    )
    assert body["nodeMajor"] == "26", f"the handler ran on Node.js {body['nodeMajor']!r}"
    assert body["temporal"] == "object", f"typeof Temporal was {body['temporal']!r}"
    assert body["plainDate"] == "function", f"typeof Temporal.PlainDate was {body['plainDate']!r}"
    assert body["loadedAtIsInstant"] is True, (
        f"Temporal.Now.instant() at module load gave no Instant: {body['loadedAtIsInstant']!r}"
    )
    expected = (datetime.date.fromisoformat(_START) + datetime.timedelta(days=_DAYS)).isoformat()
    assert body["shifted"] == expected, (
        f"{_START} plus {_DAYS} days came back {body['shifted']!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
