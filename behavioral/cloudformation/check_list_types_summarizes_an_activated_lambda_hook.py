"""list-types-summarizes-an-activated-lambda-hook."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-types-summarizes-an-activated-lambda-hook"
GROUP = "hooks"
SERVICES = ["cloudformation"]


def _gone_ok(undo, *absent_codes):
    """A cleanup that runs ``undo`` and is quiet only when the thing is already absent."""
    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise
    return _run


def _trusting_role(ctx, iam, name, principal, inline=None):
    """An IAM role ``principal`` may assume, optionally with one inline policy; removed at cleanup."""
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="invoke", PolicyDocument=json.dumps(inline))
        ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke"),
                                "NoSuchEntity"))
    return arn


def _activate(ctx, cf, alias, role_arn):
    """Activate the AWS Lambda hook under ``alias``; deactivated at cleanup."""
    ctx.on_cleanup(_gone_ok(lambda: cf.deactivate_type(Type="HOOK", TypeName=alias),
                            "TypeNotFoundException"))
    for attempt in range(8):
        try:
            return cf.activate_type(
                Type="HOOK", TypeName="AWS::Hooks::LambdaHook", PublisherId="aws-hooks",
                TypeNameAlias=alias, ExecutionRoleArn=role_arn,
            )["Arn"]
        except ClientError as exc:
            # The execution role may not be assumable by the hooks service for a few seconds.
            if exc.response["Error"]["Code"] != "CFNRegistryException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _private_hooks(ctx, cf, prefix):
    """Every PRIVATE HOOK summary whose name starts with ``prefix``, across all pages."""
    found, token = [], None
    while True:
        req = {"Visibility": "PRIVATE", "Type": "HOOK", "Filters": {"TypeNamePrefix": prefix}}
        if token:
            req["NextToken"] = token
        page = cf.list_types(**req)
        found.extend(page["TypeSummaries"])
        token = page.get("NextToken")
        if not token or (ctx.time_left() or 900.0) < 30:
            return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTypes lists an activated Lambda hook among PRIVATE hooks with its Type, alias TypeName,
    TypeArn, LastUpdated and the public hook's Description, and with no DefaultVersionId.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_TypeSummary.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    alias = f"Sim2real::Gate::{ctx.unique_name('Lt')}"
    hook_role = _trusting_role(
        ctx, iam, ctx.unique_name("sim2real-hklt-hr-"), "hooks.cloudformation.amazonaws.com")
    started = datetime.datetime.now(datetime.timezone.utc)
    type_arn = _activate(ctx, cf, alias, hook_role)

    public = cf.describe_type(Type="HOOK", TypeName="AWS::Hooks::LambdaHook", PublisherId="aws-hooks")
    deadline = time.monotonic() + 90
    while True:
        mine = [s for s in _private_hooks(ctx, cf, alias) if s["TypeName"] == alias]
        if mine or time.monotonic() > deadline:
            break
        time.sleep(2)
    listed = datetime.datetime.now(datetime.timezone.utc)
    assert len(mine) == 1, f"ListTypes(PRIVATE, HOOK) rows for the activated hook: {mine!r}"
    row = mine[0]
    partition = hook_role.split(":")[1]
    # An activated hook's ARN spells its alias with '-' in place of '::'.
    arn_shape = (f"arn:{partition}:cloudformation:{ctx.region}:{ctx.account}:type/hook/"
                 f"{alias.replace('::', '-')}")
    assert type_arn == arn_shape, f"ActivateType returned {type_arn!r}, expected {arn_shape!r}"
    seen = {k: row.get(k) for k in ("Type", "TypeName", "TypeArn", "Description",
                                     "OriginalTypeName", "PublisherId")}
    want = {"Type": "HOOK", "TypeName": alias, "TypeArn": type_arn,
            "Description": public["Description"], "OriginalTypeName": "AWS::Hooks::LambdaHook",
            "PublisherId": "aws-hooks"}
    assert seen == want, f"summary fields {seen!r}, expected {want!r}; full row {row!r}"
    # An activated public hook has no private version line, so its summary names no default version.
    absent = sorted({"DefaultVersionId", "IsActivated"} & set(row))
    assert absent == [], f"the activated hook's summary carries {absent!r}: {row!r}"
    stamp = row.get("LastUpdated")
    skew = datetime.timedelta(minutes=5)
    assert isinstance(stamp, datetime.datetime) and started - skew <= stamp <= listed + skew, (
        f"LastUpdated {stamp!r} is not between the activation ({started!r}) and the listing "
        f"({listed!r}), within a {skew} clock allowance")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
