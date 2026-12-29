"""describe-statement-granted-only-on-a-workgroup-arn-denied."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-statement-granted-only-on-a-workgroup-arn-denied"
GROUP = "permissions"
SERVICES = ["iam", "redshift-data", "redshift-serverless"]

_POLICY = "statement-reads"


def _gone_ok(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises on anything but the named not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _run


def _refusal(call):
    """``(code, message)`` of the refusal ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused and succeeded: {answer!r}")


def _grant(resource: str) -> str:
    """Statement reads on ``resource``, plus a workgroup listing that shows the policy is live."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "redshift-serverless:ListWorkgroups", "Resource": "*"},
            {"Effect": "Allow",
             "Action": ["redshift-data:DescribeStatement", "redshift-data:GetStatementResult"],
             "Resource": resource},
        ],
    })


_PROPAGATING = frozenset({"AccessDenied", "AccessDeniedException"})


def _until_allowed(call):
    """Retry ``call`` while IAM is still propagating a fresh grant or trust."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PROPAGATING or attempt == 9:
                raise
            time.sleep(min(20, 2 * 2 ** attempt))
    return None


def _past_authorization(call, what: str):
    """The refusal ``call`` gives once a fresh grant lets it past IAM (AccessDenied retried)."""
    for attempt in range(10):
        got = _refusal(call)
        if got[0] != "AccessDeniedException":
            return got
        time.sleep(min(20, 2 * 2 ** attempt))
    raise AssertionError(f"{what}: still {got!r}")


def _reader(ctx, iam, partition: str, label: str, resource: str):
    """A role this account may assume, allowed the statement reads on ``resource`` only."""
    name = ctx.unique_name(f"sim2real-xsvc-rd{label}-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert arn == f"arn:{partition}:iam::{ctx.account}:role/{name}", arn
    iam.put_role_policy(RoleName=name, PolicyName=_POLICY, PolicyDocument=_grant(resource))
    ctx.on_cleanup(_gone_ok(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName=_POLICY), "NoSuchEntity"))
    return name, arn


def _session(ctx, role_arn: str, label: str):
    sts = ctx.client("sts")
    creds = _until_allowed(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=label)["Credentials"])
    keys = {"aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"]}
    caller = ctx.client("sts", creds=keys).get_caller_identity()["Arn"]
    return keys, caller


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DescribeStatement and GetStatementResult define no resource type, so a grant scoped to a
    workgroup ARN does not allow them, while the same grant on "*" reaches the statement lookup.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_redshift-data.html
    """
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    workgroups = f"arn:{partition}:redshift-serverless:{ctx.region}:{ctx.account}:workgroup/*"

    scoped_name, scoped_arn = _reader(ctx, iam, partition, "scoped", workgroups)
    _, open_arn = _reader(ctx, iam, partition, "open", "*")

    scoped_keys, scoped_caller = _session(ctx, scoped_arn, "scoped")
    open_keys, _ = _session(ctx, open_arn, "open")
    assert scoped_caller.split(":assumed-role/")[1].split("/")[0] == scoped_name, (
        f"session is {scoped_caller!r}")
    statement_id = str(uuid.uuid4())

    # Twin control: the grant on "*" reaches the statement lookup for an id never issued.
    open_rd = ctx.client("redshift-data", creds=open_keys)
    for call in (lambda: open_rd.describe_statement(Id=statement_id),
                 lambda: open_rd.get_statement_result(Id=statement_id)):
        got = _past_authorization(call, "statement read under a '*' grant")
        assert got == ("ResourceNotFoundException", "Query does not exist."), (
            f"a statement id never issued, read under a '*' grant, gave {got!r}")

    # The scoped policy is in effect once its unscoped statement answers.
    scoped_rss = ctx.client("redshift-serverless", creds=scoped_keys)
    _until_allowed(lambda: scoped_rss.list_workgroups(maxResults=1))
    scoped_rd = ctx.client("redshift-data", creds=scoped_keys)
    for action, call in (
        ("DescribeStatement", lambda: scoped_rd.describe_statement(Id=statement_id)),
        ("GetStatementResult", lambda: scoped_rd.get_statement_result(Id=statement_id)),
    ):
        got = _refusal(call)
        assert got == ("AccessDeniedException",
                       f"User: {scoped_caller} is not authorized to perform: "
                       f"redshift-data:{action} because no identity-based policy allows the "
                       f"redshift-data:{action} action"), (
            f"{action} under a workgroup-scoped grant gave {got!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
