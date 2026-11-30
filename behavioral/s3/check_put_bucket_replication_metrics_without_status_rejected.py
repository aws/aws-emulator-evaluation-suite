"""put-bucket-replication-metrics-without-status-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-bucket-replication-metrics-without-status-rejected"
GROUP = "replication-validation"
SERVICES = ["s3"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop(undo, *gone: str):
    """A cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _versioned_bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    create = {"Bucket": name}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_drop(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _role(ctx, iam, source: str, target: str) -> str:
    name = ctx.unique_name("sim2real-replrole-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
         "Resource": f"arn:aws:s3:::{source}"},
        {"Effect": "Allow",
         "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl"],
         "Resource": f"arn:aws:s3:::{source}/*"},
        {"Effect": "Allow",
         "Action": ["s3:ReplicateObject", "s3:ReplicateDelete"],
         "Resource": f"arn:aws:s3:::{target}/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="replicate", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_drop(lambda: iam.delete_role_policy(RoleName=name, PolicyName="replicate"),
                         "NoSuchEntity"))
    return arn


def _stored(ctx, s3, bucket: str, want: list) -> list:
    """The stored (rule id, metrics status) pairs, polled until they equal ``want`` or time is up."""
    left = ctx.time_left()
    give_up = time.monotonic() + (30.0 if left is None else max(5.0, min(30.0, left / 3)))
    while True:
        rules = s3.get_bucket_replication(Bucket=bucket)["ReplicationConfiguration"]["Rules"]
        seen = [(r.get("ID"), r["Destination"].get("Metrics", {}).get("Status")) for r in rules]
        if seen == want or time.monotonic() > give_up:
            return seen
        time.sleep(2)


def _config(role: str, target: str, rule_id: str, metrics: dict) -> dict:
    return {"Role": role, "Rules": [{
        "ID": rule_id, "Priority": 1, "Status": "Enabled",
        "Filter": {"Prefix": "orders/"},
        "DeleteMarkerReplication": {"Status": "Disabled"},
        "Destination": {"Bucket": f"arn:aws:s3:::{target}", "Metrics": metrics,
                        "ReplicationTime": {"Status": "Enabled", "Time": {"Minutes": 15}}},
    }]}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketReplication refuses a rule whose Destination Metrics carries no Status as
    MalformedXML and keeps the stored configuration; the same rule with Status is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_Metrics.html
    """
    s3 = ctx.client("s3")
    # Model validation is off so the request without Status reaches S3, which decides it.
    raw = ctx.client("s3", config=Config(parameter_validation=False))
    iam = ctx.client("iam")
    source = _versioned_bucket(ctx, s3, "sim2real-replsrc-")
    target = _versioned_bucket(ctx, s3, "sim2real-repldst-")
    role = _role(ctx, iam, source, target)

    threshold = {"EventThreshold": {"Minutes": 15}}
    s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=_config(
        role, target, "with-status", {"Status": "Enabled", **threshold}))
    ctx.on_cleanup(_drop(lambda: s3.delete_bucket_replication(Bucket=source), "NoSuchBucket"))

    got = _refusal(lambda: raw.put_bucket_replication(
        Bucket=source, ReplicationConfiguration=_config(role, target, "no-status", threshold)))
    want = ("MalformedXML", "The XML you provided was not well-formed or did not validate "
            "against our published schema")
    assert got == want, f"Metrics without Status answered {got!r}, expected {want!r}"

    kept = _stored(ctx, s3, source, [("with-status", "Enabled")])
    assert kept == [("with-status", "Enabled")], (
        f"after the refused put the stored rules are {kept!r}, expected the with-status rule"
    )

    # The identical rule with its Status restored is accepted and replaces the stored one.
    s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=_config(
        role, target, "no-status", {"Status": "Enabled", **threshold}))
    now = _stored(ctx, s3, source, [("no-status", "Enabled")])
    assert now == [("no-status", "Enabled")], (
        f"with Status restored the stored rules are {now!r}, expected the no-status rule"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
