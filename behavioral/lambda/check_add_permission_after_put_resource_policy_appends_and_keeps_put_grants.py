"""add-permission-after-put-resource-policy-appends-and-keeps-put-grants."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-after-put-resource-policy-appends-and-keeps-put-grants"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_HANDLER = "def handler(event, context):\n    return {'echo': event.get('marker')}\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry(fn, code: str, attempts: int = 10):
    """Call ``fn`` again while it is refused with ``code`` (IAM propagation), backing off."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    return buf.getvalue()


def _role(ctx, iam, prefix: str, principal: dict) -> str:
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _sids(policy_text: str) -> list:
    return [s["Sid"] for s in json.loads(policy_text)["Statement"]]


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "concern:representation",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """AddPermission after PutResourcePolicy appends its statement to the stored document, leaves
    the put statements as stored, and the put grant still authorizes an invoke afterwards.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    # An execution role with no permissions: the function runs but writes no logs.
    exec_arn = _role(ctx, iam, "sim2real-rpexec-", {"Service": "lambda.amazonaws.com"})
    invoker_arn = _role(ctx, iam, "sim2real-rpcaller-", {"AWS": f"arn:aws:iam::{ctx.account}:root"})

    fn = ctx.unique_name("sim2real-rpappend-")
    created = _retry(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.12", Role=exec_arn, Handler="app.handler",
        Code={"ZipFile": _zip()}, Timeout=10, MemorySize=128, Tags={"sim2real": CHECK},
    ), "InvalidParameterValueException")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    fn_arn = created["FunctionArn"]
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    document = {"Version": "2012-10-17", "Statement": [
        {"Sid": "CallerRoleInvoke", "Effect": "Allow", "Principal": {"AWS": invoker_arn},
         "Action": "lambda:InvokeFunction", "Resource": fn_arn},
        {"Sid": "EventsInvoke", "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
         "Action": "lambda:InvokeFunction", "Resource": fn_arn,
         "Condition": {"StringEquals": {"AWS:SourceAccount": ctx.account}}},
    ]}
    # A just-created role can be refused as a principal until IAM has propagated it.
    _retry(lambda: lam.put_resource_policy(ResourceArn=fn_arn, Policy=json.dumps(document)),
           "InvalidParameterValueException")
    after_put = lam.get_resource_policy(ResourceArn=fn_arn)
    put_statements = json.loads(after_put["Policy"])["Statement"]
    assert [s["Sid"] for s in put_statements] == ["CallerRoleInvoke", "EventsInvoke"], (
        f"GetResourcePolicy after PutResourcePolicy holds Sids {_sids(after_put['Policy'])!r}"
    )

    lam.add_permission(FunctionName=fn, StatementId="BucketInvoke", Action="lambda:InvokeFunction",
                       Principal="s3.amazonaws.com", SourceAccount=ctx.account)

    after_add = lam.get_resource_policy(ResourceArn=fn_arn)
    statements = json.loads(after_add["Policy"])["Statement"]
    assert [s["Sid"] for s in statements] == ["CallerRoleInvoke", "EventsInvoke", "BucketInvoke"], (
        f"AddPermission must append after the put statements, got Sids {[s['Sid'] for s in statements]!r}"
    )
    assert statements[:2] == put_statements, (
        f"AddPermission changed the put statements: before {put_statements!r}, after {statements[:2]!r}"
    )
    added = statements[2]
    sent = {"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"}, "Action": "lambda:InvokeFunction",
            "Resource": fn_arn, "Condition": {"StringEquals": {"AWS:SourceAccount": ctx.account}}}
    assert {k: added.get(k) for k in sent} == sent, (
        f"the appended statement does not carry the AddPermission grant as sent: {added!r}"
    )
    assert after_add["RevisionId"] != after_put["RevisionId"], (
        f"AddPermission left the policy RevisionId at {after_put['RevisionId']!r}"
    )

    legacy = lam.get_policy(FunctionName=fn)
    assert _sids(legacy["Policy"]) == ["CallerRoleInvoke", "EventsInvoke", "BucketInvoke"], (
        f"GetPolicy reads a different document: Sids {_sids(legacy['Policy'])!r}"
    )

    # The put grant to the caller role still authorizes an invoke after the append.
    session = _retry(lambda: sts.assume_role(RoleArn=invoker_arn, RoleSessionName="rp-append"),
                     "AccessDenied")["Credentials"]
    caller = ctx.client("lambda", creds={
        "aws_access_key_id": session["AccessKeyId"],
        "aws_secret_access_key": session["SecretAccessKey"],
        "aws_session_token": session["SessionToken"],
    })
    marker = ctx.unique_name("m-")
    out = _retry(lambda: caller.invoke(FunctionName=fn_arn, Payload=json.dumps({"marker": marker})),
                 "AccessDeniedException")
    body = json.loads(out["Payload"].read())
    assert out["StatusCode"] == 200 and "FunctionError" not in out, (
        f"invoke under the put grant returned {out['StatusCode']!r} with {body!r}"
    )
    assert body == {"echo": marker}, f"the function answered {body!r}, expected the marker echoed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
