"""event-invoke-config-list-items-match-get-per-qualifier."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-invoke-config-list-items-match-get-per-qualifier"
GROUP = "async-invocation"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'seen': True}\n"
_FIELDS = (
    "DestinationConfig",
    "FunctionArn",
    "LastModified",
    "MaximumEventAgeInSeconds",
    "MaximumRetryAttempts",
)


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


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _execution_role(ctx, iam, invokable: list[str]) -> str:
    """A role Lambda can assume that may invoke the destination functions named."""
    name = ctx.unique_name("sim2real-eic-list-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                       "Resource": invokable}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="invoke-destinations",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke-destinations"),
        "NoSuchEntity"))
    return arn


def _delete_function(lam, name: str) -> None:
    """Delete the function and wait until a read misses it, so its role outlives it."""
    _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")()
    for _ in range(15):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {name} is still readable after its delete")


def _make_function(ctx, lam, name: str, role_arn: str) -> str:
    """CreateFunction, retried only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] == "InvalidParameterValueException"
                    and "cannot be assumed" in err.get("Message", "") and attempt < 9):
                time.sleep(min(2 ** attempt, 10))
                continue
            raise
    ctx.on_cleanup(lambda: _delete_function(lam, name))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _put_config(lam, **kw) -> None:
    """PutFunctionEventInvokeConfig, retried while the role's invoke grant propagates."""
    for attempt in range(10):
        try:
            lam.put_function_event_invoke_config(**kw)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] == "InvalidParameterValueException"
                    and "permission" in err.get("Message", "").lower() and attempt < 9):
                time.sleep(min(2 ** attempt, 10))
                continue
            raise


def _listed(lam, name: str) -> dict:
    """Every ListFunctionEventInvokeConfigs item of ``name``, keyed by FunctionArn."""
    items: dict = {}
    marker = None
    for _ in range(10):
        kw = {"FunctionName": name, "MaxItems": 1}
        if marker:
            kw["Marker"] = marker
        page = lam.list_function_event_invoke_configs(**kw)
        for item in page["FunctionEventInvokeConfigs"]:
            assert item["FunctionArn"] not in items, (
                f"{item['FunctionArn']!r} listed twice across pages")
            items[item["FunctionArn"]] = item
        marker = page.get("NextMarker")
        if not marker:
            return items
    raise AssertionError(f"listing still paging after 10 pages: {sorted(items)!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListFunctionEventInvokeConfigs item carries exactly the destinations, limits, ARN and
    LastModified that GetFunctionEventInvokeConfig returns for the same qualifier.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    subject = ctx.unique_name("sim2real-eic-list-fn-")
    ok_dest = ctx.unique_name("sim2real-eic-list-ok-")
    fail_dest = ctx.unique_name("sim2real-eic-list-ko-")
    prefix = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:"
    role_arn = _execution_role(ctx, iam, [prefix + ok_dest, prefix + fail_dest])

    ok_arn = _make_function(ctx, lam, ok_dest, role_arn)
    fail_arn = _make_function(ctx, lam, fail_dest, role_arn)
    fn_arn = _make_function(ctx, lam, subject, role_arn)
    version = lam.publish_version(FunctionName=subject)["Version"]

    _put_config(lam, FunctionName=subject, Qualifier="$LATEST", MaximumRetryAttempts=0,
                MaximumEventAgeInSeconds=120,
                DestinationConfig={"OnSuccess": {"Destination": ok_arn}})
    _put_config(lam, FunctionName=subject, Qualifier=version, MaximumRetryAttempts=2,
                MaximumEventAgeInSeconds=3600,
                DestinationConfig={"OnFailure": {"Destination": fail_arn}})

    wanted = {f"{fn_arn}:$LATEST", f"{fn_arn}:{version}"}
    deadline = time.monotonic() + 60
    listed = _listed(lam, subject)
    while set(listed) != wanted and time.monotonic() < deadline:
        time.sleep(2)
        listed = _listed(lam, subject)
    assert set(listed) == wanted, (
        f"the list must name exactly the two configured qualifiers; listed {sorted(listed)!r}")

    for qualifier, retries, age in (("$LATEST", 0, 120), (version, 2, 3600)):
        got = lam.get_function_event_invoke_config(FunctionName=subject, Qualifier=qualifier)
        item = listed[f"{fn_arn}:{qualifier}"]
        assert got["MaximumRetryAttempts"] == retries and got["MaximumEventAgeInSeconds"] == age, (
            f"{qualifier}: get returned retries {got['MaximumRetryAttempts']!r}, "
            f"age {got['MaximumEventAgeInSeconds']!r}; put {retries!r}, {age!r}")
        for field in _FIELDS:
            assert item.get(field) == got.get(field), (
                f"{qualifier}: {field} listed as {item.get(field)!r} but read as {got.get(field)!r}")
        assert sorted(item) == sorted(k for k in got if k != "ResponseMetadata"), (
            f"{qualifier}: list item keys {sorted(item)!r} differ from get keys "
            f"{sorted(k for k in got if k != 'ResponseMetadata')!r}")

    latest = listed[f"{fn_arn}:$LATEST"]["DestinationConfig"]
    pinned = listed[f"{fn_arn}:{version}"]["DestinationConfig"]
    assert latest["OnSuccess"] == {"Destination": ok_arn}, (
        f"$LATEST OnSuccess listed as {latest.get('OnSuccess')!r}")
    assert pinned["OnFailure"] == {"Destination": fail_arn}, (
        f"version {version} OnFailure listed as {pinned.get('OnFailure')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
