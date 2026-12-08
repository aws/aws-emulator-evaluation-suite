"""list-user-pools-item-agrees-with-describe-user-pool."""
from __future__ import annotations

import datetime
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-user-pools-item-agrees-with-describe-user-pool"
GROUP = "user-pools"
SERVICES = ["cognito-idp"]

_FIELDS = ("Id", "Name", "CreationDate", "LastModifiedDate", "LambdaConfig", "Status")
_HANDLER = "def handler(event, context):\n    return event\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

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
                raise AssertionError(f"log group {name!r} kept returning; {absent} clean reads")
            time.sleep(interval_s)


def _trigger_function(ctx) -> str:
    """A trigger-shaped function the pool can name; returns its ARN."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = ctx.unique_name("sim2real-lup-fn-")[:64]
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
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    fn = ctx.unique_name("sim2real-lup-fn-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = None
    for attempt in range(8):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created role takes a few seconds to become assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"
    ))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:lambda:{ctx.region}:{ctx.account}:function:{re.escape(fn)}", fn_arn or ""
    ), f"CreateFunction returned an ARN of unexpected shape: {fn_arn!r}"
    return fn_arn


def _listed(idp, pool_id: str):
    """The ListUserPools item for ``pool_id``, following NextToken; None when absent."""
    token = None
    for _ in range(50):
        kwargs = {"MaxResults": 60}
        if token:
            kwargs["NextToken"] = token
        page = idp.list_user_pools(**kwargs)
        for item in page.get("UserPools", []):
            if item["Id"] == pool_id:
                return item
        token = page.get("NextToken")
        if not token:
            return None
    raise AssertionError("ListUserPools did not stop paginating within 50 pages")


def _present(view: dict, where: str) -> None:
    """``view`` carries both timestamps as datetimes and no Status, a member no longer used."""
    assert "Status" not in view, f"{where} carries Status: {view.get('Status')!r}"
    for field in ("CreationDate", "LastModifiedDate"):
        assert isinstance(view.get(field), datetime.datetime), (
            f"{where} has no {field} timestamp: {view.get(field)!r}"
        )


def _agree(idp, pool_id: str, ctx) -> tuple:
    """Poll until the listed item carries the described values; returns both views."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(60.0, (left - 60.0) if left is not None else 60.0)
    while True:
        described = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
        want = {f: described.get(f) for f in _FIELDS}
        item = _listed(idp, pool_id)
        got = {f: item.get(f) for f in _FIELDS} if item is not None else None
        if got == want:
            _present(described, "DescribeUserPool")
            _present(item, "the ListUserPools item")
            return want, got
        if time.monotonic() > deadline:
            raise AssertionError(f"ListUserPools item {got!r} never matched DescribeUserPool {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A pool's ListUserPools item and DescribeUserPool agree on Id, Name, CreationDate,
    LastModifiedDate and LambdaConfig, and both omit Status, before and after a trigger update.
    """
    idp = ctx.client("cognito-idp")
    fn_arn = _trigger_function(ctx)
    name = ctx.unique_name("sim2real-lup-pool-")
    pool_id = idp.create_user_pool(
        PoolName=name, LambdaConfig={"PreSignUp": fn_arn}, UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"
    ))
    assert re.fullmatch(r"[\w-]+_[0-9a-zA-Z]+", pool_id), f"pool Id of unexpected shape: {pool_id!r}"

    first, _ = _agree(idp, pool_id, ctx)
    assert first["Name"] == name and first["LambdaConfig"] == {"PreSignUp": fn_arn}, (
        f"the pool reads back as {first!r}, not the name and trigger it was created with"
    )

    idp.update_user_pool(
        UserPoolId=pool_id, LambdaConfig={"PreSignUp": fn_arn, "PostConfirmation": fn_arn}
    )
    second, _ = _agree(idp, pool_id, ctx)
    assert second["LambdaConfig"] == {"PreSignUp": fn_arn, "PostConfirmation": fn_arn}, (
        f"after the update the trigger set reads {second['LambdaConfig']!r}"
    )
    assert second["CreationDate"] == first["CreationDate"], (
        f"the update moved CreationDate from {first['CreationDate']!r} to {second['CreationDate']!r}"
    )
    assert second["LastModifiedDate"] >= first["LastModifiedDate"], (
        f"LastModifiedDate went back from {first['LastModifiedDate']!r} to {second['LastModifiedDate']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
