"""alias-members-set-on-create-read-back-and-route-invocations."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-members-set-on-create-read-back-and-route-invocations"
GROUP = "aliases"
SERVICES = ["lambda"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _source(marker: str) -> bytes:
    """A zip whose handler reports which code revision served the request."""
    code = (
        "def handler(event, context):\n"
        f"    return {{'revision': {marker!r}, 'arn': context.invoked_function_arn}}\n"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", code)
    return buf.getvalue()


def _guarded(undo, *gone: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _drop_log_group(logs, name: str, budget_s: float = 150.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(5)


def _owned_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-alias-rt-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC)
    ctx.on_cleanup(_guarded(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC), "NoSuchEntity"
    ))
    return arn


def _make_function(lam, name: str, role: str) -> None:
    """Create the function, retrying only while IAM has not yet propagated the new role."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role, Handler="app.handler",
                Code={"ZipFile": _source("first")}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the execution role never became assumable by Lambda")


def _settle(lam, name: str) -> None:
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


@tags("axis:happy-path", "cap:c3", "concern:representation", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """GetAlias returns the Description, FunctionVersion, Name and RoutingConfig CreateAlias set,
    and every invocation through the weighted alias runs one of its two versions' code.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-alias-fn-")
    role = _owned_role(ctx, iam)

    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/lambda/{fn}"))
    _make_function(lam, fn, role)
    ctx.on_cleanup(_guarded(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    first = lam.publish_version(FunctionName=fn, Description="revision first")["Version"]
    lam.update_function_code(FunctionName=fn, ZipFile=_source("second"))
    _settle(lam, fn)
    second = lam.publish_version(FunctionName=fn, Description="revision second")["Version"]
    assert first != second, f"two code revisions published as the same version {first!r}"
    revision_of = {first: "first", second: "second"}

    alias = "canary"
    description = "split between two published revisions"
    routing = {"AdditionalVersionWeights": {second: 0.25}}
    created = lam.create_alias(
        FunctionName=fn, Name=alias, FunctionVersion=first,
        Description=description, RoutingConfig=routing,
    )
    ctx.on_cleanup(_guarded(lambda: lam.delete_alias(FunctionName=fn, Name=alias),
                            "ResourceNotFoundException"))
    alias_arn = created["AliasArn"]
    function_arn = lam.get_function_configuration(FunctionName=fn)["FunctionArn"]
    assert alias_arn == f"{function_arn}:{alias}", (
        f"alias ARN is not the function ARN qualified by the alias name "
        f"(last segment {alias_arn.split(':')[-1]!r})"
    )

    got = lam.get_alias(FunctionName=fn, Name=alias)
    assert got["Name"] == alias, f"GetAlias Name {got['Name']!r}, expected {alias!r}"
    assert got["FunctionVersion"] == first, (
        f"GetAlias FunctionVersion {got['FunctionVersion']!r}, expected {first!r}"
    )
    assert got["Description"] == description, (
        f"GetAlias Description {got['Description']!r}, expected {description!r}"
    )
    assert got.get("RoutingConfig") == routing, (
        f"GetAlias RoutingConfig {got.get('RoutingConfig')!r}, expected {routing!r}"
    )
    assert got["AliasArn"] == alias_arn, "GetAlias AliasArn differs from the one CreateAlias returned"
    assert got["RevisionId"] == created["RevisionId"], (
        "GetAlias RevisionId differs from CreateAlias's although nothing changed the alias"
    )

    for _ in range(8):
        out = lam.invoke(FunctionName=fn, Qualifier=alias, Payload=b"{}")
        assert "FunctionError" not in out, f"alias invocation errored: {out['Payload'].read()!r}"
        body = json.loads(out["Payload"].read())
        executed = out["ExecutedVersion"]
        assert executed in revision_of, (
            f"alias ran version {executed!r}, outside its routing set {sorted(revision_of)!r}"
        )
        assert body["revision"] == revision_of[executed], (
            f"version {executed!r} ran code {body['revision']!r}, "
            f"expected {revision_of[executed]!r}"
        )
        assert body["arn"] == alias_arn, (
            "the invoked function ARN seen by the handler is not the alias ARN"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
