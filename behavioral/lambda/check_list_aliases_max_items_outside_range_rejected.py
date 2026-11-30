"""list-aliases-max-items-outside-range-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-aliases-max-items-outside-range-rejected"
GROUP = "pagination"
SERVICES = ["lambda"]

_SOURCE = "def main(event, context):\n    return {'alias_probe': True}\n"
_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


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
    name = ctx.unique_name("sim2real-alrange-role-")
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


def _make_function(ctx, lam, role_arn) -> str:
    name = ctx.unique_name("sim2real-alrange-fn-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    # A role created moments ago is not yet assumable by Lambda: bounded retry with backoff.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="entry.main",
                Code={"ZipFile": _package()},
                Timeout=10,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 45}
    )
    return name


def _alias_names(lam, fn, max_items):
    """Every alias name ListAliases yields when paged at ``max_items``, and the page count."""
    names, pages, marker = [], 0, None
    while True:
        kwargs = {"FunctionName": fn, "MaxItems": max_items}
        if marker:
            kwargs["Marker"] = marker
        page = lam.list_aliases(**kwargs)
        pages += 1
        batch = [a["Name"] for a in page["Aliases"]]
        assert len(batch) <= max_items, (
            f"a page asked for at most {max_items} aliases and held {len(batch)}: {batch!r}"
        )
        names.extend(batch)
        marker = page.get("NextMarker")
        if not marker:
            return names, pages
        assert pages < 10, f"ListAliases kept returning a NextMarker after {pages} pages"


@tags("axis:rejection", "cap:c1","concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAliases honours MaxItems at both ends of 1..10000 and refuses 0 and 10001 with a
    ValidationException naming the violated bound, rather than clamping the page size."""
    lam = ctx.client("lambda")
    raw = ctx.client("lambda", config=Config(parameter_validation=False))

    fn = _make_function(ctx, lam, _exec_role(ctx))
    version = lam.publish_version(FunctionName=fn)["Version"]
    wanted = {"blue", "green"}
    for alias in sorted(wanted):
        lam.create_alias(FunctionName=fn, Name=alias, FunctionVersion=version)
        ctx.on_cleanup(_teardown(
            lambda a=alias: lam.delete_alias(FunctionName=fn, Name=a), "ResourceNotFoundException"
        ))

    # The lower bound: one alias per page, so two aliases take two pages.
    smallest, pages = _alias_names(lam, fn, 1)
    assert sorted(smallest) == sorted(wanted), f"MaxItems=1 paged out {smallest!r}"
    assert pages == 2, f"two aliases at MaxItems=1 took {pages} page(s), expected 2"

    # The upper bound: both aliases on one page with no marker.
    largest, pages = _alias_names(lam, fn, 10000)
    assert sorted(largest) == sorted(wanted), f"MaxItems=10000 returned {largest!r}"
    assert pages == 1, f"MaxItems=10000 took {pages} page(s) for two aliases, expected 1"

    below = _refusal(lambda: raw.list_aliases(FunctionName=fn, MaxItems=0))
    assert below == (
        "ValidationException",
        "1 validation error detected: Value '0' at 'maxItems' failed to satisfy constraint: "
        "Member must have value greater than or equal to 1",
    ), f"MaxItems=0 was answered {below!r}"

    above = _refusal(lambda: raw.list_aliases(FunctionName=fn, MaxItems=10001))
    assert above == (
        "ValidationException",
        "1 validation error detected: Value '10001' at 'maxItems' failed to satisfy constraint: "
        "Member must have value less than or equal to 10000",
    ), f"MaxItems=10001 was answered {above!r}"

    # The refusals changed nothing: the same client still lists both aliases afterwards.
    after = {a["Name"] for a in raw.list_aliases(FunctionName=fn, MaxItems=10000)["Aliases"]}
    assert after == wanted, f"after the refused calls ListAliases returned {sorted(after)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
