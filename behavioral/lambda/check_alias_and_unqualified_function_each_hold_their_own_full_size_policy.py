"""alias-and-unqualified-function-each-hold-their-own-full-size-policy."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-and-unqualified-function-each-hold-their-own-full-size-policy"
GROUP = "permissions"
SERVICES = ["lambda"]

_SIZE = 20480
_ROLE_NOT_READY = "The role defined for the function cannot be assumed by Lambda."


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


def _full_policy(account: str, arn: str, label: str) -> str:
    """A compact policy of exactly ``_SIZE`` characters granting reads on ``arn``."""

    def build(count: int, extra: int) -> str:
        stmts = [{
            "Sid": f"{label}{i:03d}" + "z" * (extra // count + (1 if i < extra % count else 0)),
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "lambda:GetFunctionConfiguration",
            "Resource": arn,
        } for i in range(count)]
        return json.dumps({"Version": "2012-10-17", "Statement": stmts}, separators=(",", ":"))

    count = 1
    while len(build(count + 1, 0)) <= _SIZE:
        count += 1
    doc = build(count, _SIZE - len(build(count, 0)))
    assert len(doc) == _SIZE, f"built a {len(doc)}-character policy for {label}, wanted {_SIZE}"
    return doc


def _sids(policy: dict) -> set:
    return {s["Sid"] for s in policy["Statement"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An alias and the unqualified function each store a full 20480-character policy side by
    side, and each qualifier reads back exactly the document written to it.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-qualpol-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fn.py", "def handler(event, context):\n    return None\n")
    fn = ctx.unique_name("sim2real-qualpol-fn-")
    deadline = time.monotonic() + 90
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="fn.handler", Role=role_arn,
                Code={"ZipFile": buf.getvalue()}, MemorySize=128, Timeout=5,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # Lambda refuses a just-created role until IAM makes it assumable.
            msg = exc.response["Error"].get("Message")
            if msg != _ROLE_NOT_READY or attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    fn_arn = created["FunctionArn"]
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )

    version = lam.publish_version(FunctionName=fn)["Version"]
    alias_arn = lam.create_alias(FunctionName=fn, Name="stable", FunctionVersion=version)["AliasArn"]
    assert alias_arn == f"{fn_arn}:stable", f"CreateAlias returned an ARN of shape {alias_arn!r}"

    base_doc = _full_policy(ctx.account, fn_arn, "Base")
    alias_doc = _full_policy(ctx.account, alias_arn, "Stable")
    lam.put_resource_policy(ResourceArn=fn_arn, Policy=base_doc)
    lam.put_resource_policy(ResourceArn=alias_arn, Policy=alias_doc)

    base_read = json.loads(lam.get_resource_policy(ResourceArn=fn_arn)["Policy"])
    alias_read = json.loads(lam.get_resource_policy(ResourceArn=alias_arn)["Policy"])
    assert base_read == json.loads(base_doc), (
        f"GetResourcePolicy on the function returned {len(base_read.get('Statement', []))} "
        f"statements that differ from the {len(json.loads(base_doc)['Statement'])} written"
    )
    assert alias_read == json.loads(alias_doc), (
        f"GetResourcePolicy on the alias returned {len(alias_read.get('Statement', []))} "
        f"statements that differ from the {len(json.loads(alias_doc)['Statement'])} written"
    )

    legacy_base = json.loads(lam.get_policy(FunctionName=fn)["Policy"])
    legacy_alias = json.loads(lam.get_policy(FunctionName=fn, Qualifier="stable")["Policy"])
    assert legacy_base == base_read, (
        "GetPolicy without a qualifier returned a document other than the function's policy"
    )
    assert legacy_alias == alias_read, (
        "GetPolicy for the alias returned a document other than the alias's policy"
    )
    assert not _sids(legacy_base) & _sids(legacy_alias), (
        "the unqualified and alias policies share statements; each must hold only its own"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
