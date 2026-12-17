"""create-function-arn-addresses-the-function-it-created."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-arn-addresses-the-function-it-created"
GROUP = "function-identity"
SERVICES = ["lambda"]

_SOURCE = (
    "def handler(event, context):\n"
    "    return {'invoked': context.invoked_function_arn, 'name': context.function_name,\n"
    "            'version': context.function_version, 'echo': event.get('token')}\n"
)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("who.py", _SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _active(lam, fn: str) -> None:
    deadline = time.monotonic() + 90
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn)
        if cfg.get("State") == "Active":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"function never became Active: State={cfg.get('State')!r}")
        time.sleep(2)


def _call(lam, target: str, token: str) -> dict:
    resp = lam.invoke(FunctionName=target, Payload=json.dumps({"token": token}).encode())
    body = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke answered {resp['StatusCode']!r} {resp.get('FunctionError')!r}: {body[:200]!r}"
    )
    return json.loads(body)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """The FunctionArn CreateFunction answers names that function: it invokes the code, the runtime
    sees it as its invoked ARN, versions extend it, and once deleted it addresses nothing.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-cf-arn-")
    role = ctx.unique_name("sim2real-cf-arn-role-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    created = None
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="who.handler",
                Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role takes a few seconds to become assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    arn = created["FunctionArn"]
    partition = role_arn.split(":")[1]
    expected = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    assert arn == expected, f"CreateFunction answered a FunctionArn of length {len(arn)}, not {fn}'s"
    _active(lam, fn)

    got = lam.get_function(FunctionName=arn)["Configuration"]
    assert (got["FunctionName"], got["FunctionArn"]) == (fn, arn), (
        f"GetFunction by the ARN read {got['FunctionName']!r}"
    )
    listed = {
        f["FunctionArn"]
        for page in lam.get_paginator("list_functions").paginate()
        for f in page["Functions"]
        if f["FunctionName"] == fn
    }
    assert listed == {arn}, f"ListFunctions lists {len(listed)} ARN(s) for the function"

    by_arn = _call(lam, arn, "by-arn")
    assert by_arn == {"invoked": arn, "name": fn, "version": "$LATEST", "echo": "by-arn"}, (
        f"invoking by the ARN ran as name={by_arn.get('name')!r} version={by_arn.get('version')!r} "
        f"echo={by_arn.get('echo')!r}; invoked ARN matches: {by_arn.get('invoked') == arn}"
    )
    latest = _call(lam, f"{arn}:$LATEST", "latest")
    assert (latest["invoked"], latest["version"]) == (f"{arn}:$LATEST", "$LATEST"), (
        f"the $LATEST-qualified ARN ran as version {latest['version']!r}; invoked ARN matches: "
        f"{latest['invoked'] == f'{arn}:$LATEST'}"
    )

    published = lam.publish_version(FunctionName=arn)
    assert (published["Version"], published["FunctionArn"]) == ("1", f"{arn}:1"), (
        f"PublishVersion by the ARN minted version {published['Version']!r}; "
        f"qualified ARN extends it: {published['FunctionArn'] == f'{arn}:1'}"
    )
    v1 = _call(lam, published["FunctionArn"], "v1")
    assert (v1["invoked"], v1["version"]) == (f"{arn}:1", "1"), (
        f"version 1's ARN ran as version {v1['version']!r}"
    )

    lam.delete_function(FunctionName=arn)
    try:
        lam.get_function(FunctionName=arn)
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err["Message"]) == (
            "ResourceNotFoundException", f"Function not found: {arn}"
        ), f"reading the deleted function by its ARN answered {err['Code']!r}: {err['Message']!r}"
    else:
        raise AssertionError("GetFunction still reads the deleted function by its ARN")
    try:
        lam.invoke(FunctionName=arn, Payload=b"{}")
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err["Message"]) == (
            "ResourceNotFoundException", f"Function not found: {arn}:$LATEST"
        ), f"invoking the deleted function by its ARN answered {err['Code']!r}: {err['Message']!r}"
    else:
        raise AssertionError("Invoke still runs the deleted function by its ARN")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
