"""lambda-import-unpublished-version-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-import-unpublished-version-rejected"
GROUP = "lambda-import"
SERVICES = ["greengrassv2", "iam", "lambda"]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal; an unexpected success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the import was accepted: {result!r}")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", "def entry(event, context):\n    return len(event)\n")
    return buf.getvalue()


def _import(ctx, gg, lambda_arn: str, *, tagged: bool) -> dict:
    """Import ``lambda_arn``; whatever is created is deleted at the end, refused input included."""
    extra = {"tags": {"sim2real": CHECK}} if tagged else {}
    created = gg.create_component_version(lambdaFunction={"lambdaArn": lambda_arn}, **extra)
    ctx.on_cleanup(_teardown(lambda arn=created["arn"]: gg.delete_component(arn=arn),
                             "ResourceNotFoundException"))
    return created


def _own_versions(gg, ctx, name: str) -> list[str]:
    arn = f"arn:aws:greengrass:{ctx.region}:{ctx.account}:components:{name}"
    pages = gg.get_paginator("list_component_versions").paginate(arn=arn)
    return sorted(v["componentVersion"] for page in pages for v in page["componentVersions"])


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Importing a Lambda version that is not published is refused and adds no component version,
    while the same function's published version imports as <version>.0.0.

    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_LambdaFunctionRecipeSource.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    gg = ctx.client("greengrassv2")
    logs = ctx.client("logs")

    role_name = ctx.unique_name("sim2real-xsvc-ggrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-ggver-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            unqualified = lam.create_function(
                FunctionName=fn, Runtime="python3.11", Role=role_arn, Handler="main.entry",
                Code={"ZipFile": _zip()}, Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    first = lam.publish_version(FunctionName=fn)
    assert first["Version"] == "1", f"the first published version is {first['Version']!r}"

    created = _import(ctx, gg, first["FunctionArn"], tagged=True)
    assert (created["componentName"], created["componentVersion"]) == (fn, "1.0.0"), (
        f"importing the published version made {created['componentVersion']!r}; "
        f"named after the function: {created['componentName'] == fn}")

    pending_arn = f"{unqualified}:2"
    got = _refusal(lambda: _import(ctx, gg, pending_arn, tagged=False))
    expected = ("ValidationException", "Invalid Input: Validation Error: "
                f"{{{pending_arn}=No corresponding Lambda function found for specified ARN}}")
    assert got == expected, f"importing an unpublished version answered {got!r}"

    timeout_s = _budget_s(ctx, 240.0, 60)
    deadline = time.monotonic() + timeout_s
    while True:
        versions = _own_versions(gg, ctx, fn)
        if versions:
            break
        if time.monotonic() >= deadline and timeout_s < 240.0:
            raise TimeoutError(
                "the accepted import never appeared in ListComponentVersions: "
                "the run budget ended first; not graded"
            )
        assert time.monotonic() < deadline, "the accepted import never appeared in ListComponentVersions"
        time.sleep(2)
    assert versions == ["1.0.0"], (
        f"the function's component lists versions {versions!r}; only 1.0.0 was importable")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
