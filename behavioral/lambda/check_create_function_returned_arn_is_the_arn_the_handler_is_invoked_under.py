"""create-function-returned-arn-is-the-arn-the-handler-is-invoked-under."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-returned-arn-is-the-arn-the-handler-is-invoked-under"
GROUP = "function-identity"
SERVICES = ["lambda"]

_HANDLER = '''
def handler(event, context):
    return {
        "invoked": context.invoked_function_arn,
        "name": context.function_name,
        "version": context.function_version,
        "nonce": event.get("nonce"),
    }
'''

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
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


def _zip_of(source: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("main.py", source)
    return out.getvalue()


def _execution_role(ctx) -> str:
    """A role Lambda may assume, with no permissions beyond running the handler."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-arnid-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_ASSUME),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _invoke(lam, function: str, nonce: str, qualifier: str | None = None) -> dict:
    kwargs = {"FunctionName": function, "Payload": json.dumps({"nonce": nonce}).encode()}
    if qualifier:
        kwargs["Qualifier"] = qualifier
    resp = lam.invoke(**kwargs)
    body = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke of the new function answered {resp['StatusCode']!r} "
        f"{resp.get('FunctionError')!r}: {body[:300]!r}"
    )
    return json.loads(body)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFunction returns as FunctionArn the exact ARN the running handler sees itself invoked
    under, so the returned ARN addresses the new function for reads and for invokes.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-arnid-fn-")
    role = _execution_role(ctx)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))

    created = None
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role, Handler="main.handler",
                Code={"ZipFile": _zip_of(_HANDLER)}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role is not assumable by Lambda for a few seconds.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    assert created is not None, "CreateFunction never succeeded within its role-propagation retries"

    expected_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}"
    returned_arn = created.get("FunctionArn")
    assert returned_arn == expected_arn, (
        f"CreateFunction returned FunctionArn of shape {returned_arn!r}, expected the unqualified "
        f"function ARN in this account and region"
    )
    assert created.get("FunctionName") == name, (
        f"CreateFunction returned FunctionName {created.get('FunctionName')!r}"
    )

    lam.get_waiter("function_active_v2").wait(
        FunctionName=returned_arn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    config = lam.get_function_configuration(FunctionName=returned_arn)
    assert config["FunctionArn"] == returned_arn and config["FunctionName"] == name, (
        f"reading by the returned ARN gave FunctionArn match "
        f"{config['FunctionArn'] == returned_arn} and name {config['FunctionName']!r}"
    )

    nonce = ctx.unique_name("n-")
    seen = _invoke(lam, returned_arn, nonce)
    assert seen["invoked"] == returned_arn, (
        f"the handler saw itself invoked under an ARN equal to FunctionArn: "
        f"{seen['invoked'] == returned_arn}; it saw {seen['invoked']!r}"
    )
    assert (seen["name"], seen["version"], seen["nonce"]) == (name, "$LATEST", nonce), (
        f"the handler reported name match {seen['name'] == name}, version {seen['version']!r} "
        f"and nonce match {seen['nonce'] == nonce}"
    )

    qualified = _invoke(lam, returned_arn, nonce, qualifier="$LATEST")
    assert qualified["invoked"] == f"{returned_arn}:$LATEST", (
        f"invoking FunctionArn with Qualifier $LATEST: the handler saw an ARN equal to "
        f"FunctionArn plus ':$LATEST': {qualified['invoked'] == returned_arn + ':$LATEST'}"
    )

    by_name = _invoke(lam, name, nonce)
    assert by_name["invoked"] == expected_arn, (
        f"invoking by bare name: the handler saw the full function ARN: "
        f"{by_name['invoked'] == expected_arn}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
