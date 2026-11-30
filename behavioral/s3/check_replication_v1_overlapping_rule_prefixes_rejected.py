"""replication-v1-overlapping-rule-prefixes-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-v1-overlapping-rule-prefixes-rejected"
GROUP = "replication-filter"
SERVICES = ["s3"]

_OUTER = "invoices/"
_INNER = "invoices/2025/"
_DISJOINT = "receipts/"
_REPLACEMENT = "archive/"
_CODE = "InvalidRequest"
_MESSAGE = f"Found overlapping prefixes '{_OUTER}' and '{_INNER}'"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {outcome!r}")


def _bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    body = {"Bucket": name}
    if ctx.region != "us-east-1":
        body["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**body)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _role(ctx, iam, source: str, dest: str) -> str:
    name = ctx.unique_name("sim2real-s3ovl-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                       "Principal": {"Service": "s3.amazonaws.com"}}],
    })
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def remove() -> None:
        iam.delete_role_policy(RoleName=name, PolicyName="replicate")
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(remove, "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="replicate", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
             "Resource": f"arn:aws:s3:::{source}"},
            {"Effect": "Allow", "Action": ["s3:GetObjectVersionForReplication"],
             "Resource": f"arn:aws:s3:::{source}/*"},
            {"Effect": "Allow", "Action": ["s3:ReplicateObject"],
             "Resource": f"arn:aws:s3:::{dest}/*"},
        ],
    }))
    return arn


def _config(role_arn: str, dest: str, *prefixes: str) -> dict:
    return {
        "Role": role_arn,
        "Rules": [
            {"ID": f"rule-{i}", "Prefix": p, "Status": "Enabled",
             "Destination": {"Bucket": f"arn:aws:s3:::{dest}"}}
            for i, p in enumerate(prefixes)
        ],
    }


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A V1 replication configuration whose rule prefixes overlap is refused and leaves the bucket's
    accepted configuration of disjoint prefixes in place, while a disjoint replacement is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ReplicationRule.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = _bucket(ctx, s3, "sim2real-ovlsrc-")
    dest = _bucket(ctx, s3, "sim2real-ovldst-")
    role_arn = _role(ctx, iam, source, dest)

    disjoint = _config(role_arn, dest, _OUTER, _DISJOINT)
    left = ctx.time_left()
    stop = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    # A role created moments ago can be refused until IAM has propagated it.
    for attempt in range(8):
        try:
            s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=disjoint)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidRequest", "AccessDenied"):
                raise
            if attempt == 7 or time.monotonic() > stop:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 15.0))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket_replication(Bucket=source), "NoSuchBucket"))

    code, message = _refused(lambda: s3.put_bucket_replication(
        Bucket=source, ReplicationConfiguration=_config(role_arn, dest, _OUTER, _INNER),
    ))
    assert code == _CODE, f"overlapping prefixes {_OUTER!r} and {_INNER!r} were refused with {code!r}"
    assert message == _MESSAGE, f"the overlap refusal's message was {message!r}"

    rules = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    prefixes = sorted(r.get("Prefix") for r in rules)
    assert prefixes == sorted([_OUTER, _DISJOINT]), (
        f"after the refusal the bucket replicates prefixes {prefixes!r}, expected the accepted "
        f"{sorted([_OUTER, _DISJOINT])!r}"
    )

    s3.put_bucket_replication(
        Bucket=source, ReplicationConfiguration=_config(role_arn, dest, _OUTER, _REPLACEMENT),
    )
    rules = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    prefixes = sorted(r.get("Prefix") for r in rules)
    assert prefixes == sorted([_OUTER, _REPLACEMENT]), (
        f"a disjoint replacement left the bucket replicating prefixes {prefixes!r}, expected "
        f"{sorted([_OUTER, _REPLACEMENT])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
