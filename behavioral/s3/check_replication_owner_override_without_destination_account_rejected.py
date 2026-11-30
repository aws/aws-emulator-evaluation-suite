"""replication-owner-override-without-destination-account-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-owner-override-without-destination-account-rejected"
GROUP = "replication"
SERVICES = ["s3"]

_NO_ACCOUNT = (
    "InvalidRequest",
    "Account must be specified if the Owner in AccessControlTranslation has a value",
)
_EMPTY_ACCOUNT = ("InvalidArgument", "Account must contain a valid AccountId", "Account")
_FOREIGN_OWNER = (
    "InvalidArgument",
    "The destination bucket owner is different from the one specified in Account",
    "Account",
)
_NOT_CONFIGURED = ("ReplicationConfigurationNotFoundError", "The replication configuration was not found")
_OVERRIDE = {"Owner": "Destination"}


def _refused(call) -> dict:
    """The Error block ``call`` is answered with; an accepted call raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the request was expected to be refused, but it was accepted: {answer!r}")


def _gone(call, *codes: str):
    """A cleanup that runs ``call`` and treats only ``codes`` as already deleted."""

    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _make_bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_gone(lambda b=name: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _config(role_arn: str, target: str, rule_id: str, destination_extra: dict) -> dict:
    destination = {"Bucket": f"arn:aws:s3:::{target}", **destination_extra}
    rule = {
        "ID": rule_id,
        "Priority": 2,
        "Status": "Enabled",
        "Filter": {"Prefix": "invoices/"},
        "DeleteMarkerReplication": {"Status": "Disabled"},
        "Destination": destination,
    }
    return {"Role": role_arn, "Rules": [rule]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A replication rule asking S3 to hand replicas to the destination owner is refused unless
    its destination names that owner's account, and every refusal leaves the stored rules as they were.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-change-owner.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-ownover-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    source = _make_bucket(ctx, s3, "sim2real-ownover-src-")
    target = _make_bucket(ctx, s3, "sim2real-ownover-dst-")

    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
                "Resource": f"arn:aws:s3:::{source}",
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl", "s3:GetObjectVersionTagging"],
                "Resource": f"arn:aws:s3:::{source}/*",
            },
            {
                "Effect": "Allow",
                "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags", "s3:ObjectOwnerOverrideToBucketOwner"],
                "Resource": f"arn:aws:s3:::{target}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="replicate-invoices", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _gone(lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="replicate-invoices"), "NoSuchEntity")
    )
    ctx.on_cleanup(_gone(lambda b=source: s3.delete_bucket_replication(Bucket=b), "NoSuchBucket"))

    def put(rule_id: str, extra: dict):
        return s3.put_bucket_replication(
            Bucket=source, ReplicationConfiguration=_config(role_arn, target, rule_id, extra)
        )

    def stored() -> dict:
        return s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"][0]

    missing = _refused(lambda: put("invoices-to-archive", {"AccessControlTranslation": _OVERRIDE}))
    got = (missing.get("Code"), missing.get("Message"))
    assert got == _NO_ACCOUNT, f"owner override with no Account: expected {_NO_ACCOUNT!r}, got {got!r}"

    empty = _refused(
        lambda: put("invoices-to-archive", {"AccessControlTranslation": _OVERRIDE, "Account": ""})
    )
    got = (empty.get("Code"), empty.get("Message"), empty.get("ArgumentName"))
    assert got == _EMPTY_ACCOUNT, f"owner override with an empty Account: expected {_EMPTY_ACCOUNT!r}, got {got!r}"

    other = _refused(
        lambda: put("invoices-to-archive", {"AccessControlTranslation": _OVERRIDE, "Account": "not-an-account"})
    )
    got = (other.get("Code"), other.get("Message"), other.get("ArgumentName"))
    assert got == _FOREIGN_OWNER, f"Account naming no bucket owner: expected {_FOREIGN_OWNER!r}, got {got!r}"

    nothing = _refused(lambda: s3.get_bucket_replication(Bucket=source))
    got = (nothing.get("Code"), nothing.get("Message"))
    assert got == _NOT_CONFIGURED, f"after three refusals the bucket must hold no rules: expected {_NOT_CONFIGURED!r}, got {got!r}"

    # The legal neighbour: the same override with the destination owner's account is stored.
    put("invoices-to-archive", {"AccessControlTranslation": _OVERRIDE, "Account": ctx.account})
    first = stored()
    dest = first["Destination"]
    assert first["ID"] == "invoices-to-archive", f"stored rule id {first['ID']!r}, expected 'invoices-to-archive'"
    assert dest.get("AccessControlTranslation") == _OVERRIDE, (
        f"stored override {dest.get('AccessControlTranslation')!r}, expected {_OVERRIDE!r}"
    )
    assert dest.get("Account") == ctx.account, "stored destination Account is not the caller's account"

    again = _refused(lambda: put("invoices-to-archive-v2", {"AccessControlTranslation": _OVERRIDE}))
    got = (again.get("Code"), again.get("Message"))
    assert got == _NO_ACCOUNT, f"refused replacement: expected {_NO_ACCOUNT!r}, got {got!r}"
    kept = stored()
    assert kept == first, f"a refused replacement changed the stored rule to {kept!r}"

    # Account alone, without the override, is accepted and the override is dropped.
    put("invoices-to-archive-v3", {"Account": ctx.account})
    last = stored()
    assert last["ID"] == "invoices-to-archive-v3", f"stored rule id {last['ID']!r}, expected 'invoices-to-archive-v3'"
    assert "AccessControlTranslation" not in last["Destination"], (
        f"override still stored after it was removed: {last['Destination']!r}"
    )
    assert last["Destination"].get("Account") == ctx.account, "Account was not kept on the rule without the override"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
