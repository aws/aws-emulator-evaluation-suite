"""describe-connections-arn-scoped-grant-unscoped-call-denied."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-connections-arn-scoped-grant-unscoped-call-denied"
GROUP = "permissions"
SERVICES = ["directconnect", "iam"]

_SESSION = "sim2real-dx-reader"


def _trust(account: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })


def _allow_describe(resource: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "directconnect:DescribeConnections",
            "Resource": resource,
        }],
    })


def _ignore_missing(undo):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
    return run_undo


def _make_role(ctx, iam, resource: str) -> tuple:
    """A role this check owns whose only grant is DescribeConnections on ``resource``."""
    name = ctx.unique_name("sim2real-xsvc-dx-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_trust(ctx.account),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=name)))
    assert arn == f"arn:aws:iam::{ctx.account}:role/{name}", f"role ARN {arn!r}"
    iam.put_role_policy(RoleName=name, PolicyName="dx", PolicyDocument=_allow_describe(resource))
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role_policy(RoleName=name, PolicyName="dx")))
    return name, arn


def _session(ctx, sts, role_arn: str):
    delay = 1.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    return ctx.client("directconnect", creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    })


def _answer(fn):
    """('ok', response) or (code, message); a grant still applying is retried a bounded number of times."""
    delay = 1.0
    for attempt in range(8):
        try:
            return "ok", fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "AccessDeniedException" and attempt < 7:
                time.sleep(delay)
                delay = min(delay * 2, 8.0)
                continue
            return err["Code"], err.get("Message", "")
    raise AssertionError("no answer")


def _refused(fn):
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got {result!r}")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DescribeConnections grant on Resource * applies with or without a connection id, while a grant
    on one connection ARN applies only to calls naming that id: the unscoped call is denied.

    Reference: https://docs.aws.amazon.com/directconnect/latest/UserGuide/security_iam_id-based-policy-examples.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    absent_id = "dxcon-" + uuid.uuid4().hex[:8]
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    conn_arn = f"arn:{partition}:directconnect:{ctx.region}:{ctx.account}:dxcon/{absent_id}"

    _, wide_arn = _make_role(ctx, iam, "*")
    narrow_name, narrow_arn = _make_role(ctx, iam, conn_arn)
    wide = _session(ctx, sts, wide_arn)
    narrow = _session(ctx, sts, narrow_arn)

    # Resource "*": both the unscoped and the id-scoped call get past authorization.
    status, listing = _answer(lambda: wide.describe_connections())
    assert status == "ok", f"unscoped call under a * grant answered {status!r}: {listing!r}"
    assert isinstance(listing.get("connections"), list), f"no connections list: {listing!r}"
    status, by_id = _answer(lambda: wide.describe_connections(connectionId=absent_id))
    assert status == "ok", f"id-scoped call under a * grant answered {status!r}: {by_id!r}"
    assert by_id["connections"] == [], f"an unknown id listed {by_id['connections']!r}"

    # Resource is one connection ARN: the call naming that id is authorized like the * grant.
    status, by_id = _answer(lambda: narrow.describe_connections(connectionId=absent_id))
    assert status == "ok", f"id-scoped call under an ARN grant answered {status!r}: {by_id!r}"
    assert by_id["connections"] == [], f"an unknown id listed {by_id['connections']!r}"

    # ...and the same role calling without the id is denied.
    denied = _refused(lambda: narrow.describe_connections())
    caller = f"arn:{partition}:sts::{ctx.account}:assumed-role/{narrow_name}/{_SESSION}"
    expected = (
        f"User: {caller} is not authorized to perform: directconnect:DescribeConnections "
        f"because no identity-based policy allows the directconnect:DescribeConnections action"
    )
    assert denied == ("AccessDeniedException", expected), (
        f"unscoped call under an ARN grant answered {denied!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
