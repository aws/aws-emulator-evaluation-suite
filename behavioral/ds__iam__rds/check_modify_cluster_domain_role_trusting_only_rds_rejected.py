"""modify-cluster-domain-role-trusting-only-rds-rejected."""
from __future__ import annotations

import json
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-cluster-domain-role-trusting-only-rds-rejected"
GROUP = "kerberos-domain"
SERVICES = ["ds", "iam", "rds"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_ROLE_REFUSAL = (
    "IAM role provided is not valid, please check that the role exists and has the correct policies"
)
_DS_ACCESS = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "ds:DescribeDirectories",
                "ds:AuthorizeApplication",
                "ds:UnauthorizeApplication",
                "ds:GetAuthorizedApplicationDetails",
            ],
            "Resource": "*",
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30))


def _directory_ids(ds) -> set[str]:
    ids: set[str] = set()
    token = None
    while True:
        page = ds.describe_directories(**({"NextToken": token} if token else {}))
        ids.update(d["DirectoryId"] for d in page["DirectoryDescriptions"])
        token = page.get("NextToken")
        if not token:
            return ids


def _trust(service: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
            ],
        }
    )


def _role(ctx, iam, service: str, *, directory_policy: bool) -> str:
    name = ctx.unique_name("sim2real-rdsdomain-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(service), Tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if directory_policy:
        _grant(ctx, iam, name)
    return name


def _grant(ctx, iam, name: str) -> None:
    iam.put_role_policy(RoleName=name, PolicyName="directory", PolicyDocument=json.dumps(_DS_ACCESS))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="directory"), "NoSuchEntity")
    )


def _subnet_group(ctx, rds) -> str:
    name = ctx.unique_name("sim2real-rdsdomain-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real kerberos domain subnets",
        SubnetIds=ctx.network().subnet_ids,
        Tags=[_TAG],
    )

    def drop() -> None:
        # The group is in use until its cluster has finished deleting.
        pause = 2.0
        for _ in range(10):
            try:
                rds.delete_db_subnet_group(DBSubnetGroupName=name)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "DBSubnetGroupNotFoundFault":
                    return
                if code != "InvalidDBSubnetGroupStateFault":
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
        raise AssertionError(f"subnet group {name} stayed in use")

    ctx.on_cleanup(drop)
    return name


def _describe(rds, cluster_id: str) -> dict:
    return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]


def _wait_available(ctx, rds, cluster_id: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 900)
    while True:
        cluster = _describe(rds, cluster_id)
        if cluster["Status"] == "available":
            return cluster
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster never became available; status {cluster['Status']!r}")
        time.sleep(2)


def _delete_cluster(ctx, rds, cluster_id: str) -> None:
    """Delete the cluster and return once a describe no longer finds it."""
    deadline = time.monotonic() + _budget(ctx, 600)
    pause = 2.0
    while True:
        try:
            rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    while True:
        try:
            _describe(rds, cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {cluster_id} still present after its delete")
        time.sleep(2)


def _modify(rds, cluster_id: str, directory_id: str, role: str) -> tuple[str, str]:
    return _refused(
        lambda: rds.modify_db_cluster(
            DBClusterIdentifier=cluster_id,
            Domain=directory_id,
            DomainIAMRoleName=role,
            ApplyImmediately=True,
        )
    )


def _past_role(rds, cluster_id: str, directory_id: str, role: str) -> tuple[str, str]:
    """The refusal once the role passes validation; retried only while an IAM change propagates."""
    pause = 2.0
    for _ in range(7):
        got = _modify(rds, cluster_id, directory_id, role)
        if got != ("InvalidParameterCombination", _ROLE_REFUSAL):
            return got
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    return _modify(rds, cluster_id, directory_id, role)


def _cluster(ctx, rds) -> tuple[str, str]:
    """An available aurora-postgresql cluster with no instances, and a directory id never made."""
    cluster_id = ctx.unique_name("sim2real-rdsdomain-")
    subnets = _subnet_group(ctx, rds)
    password = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(24))
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        MasterUsername="domainowner",
        MasterUserPassword=password,
        DBSubnetGroupName=subnets,
        Tags=[_TAG],
    )
    ctx.on_cleanup(lambda: _delete_cluster(ctx, rds, cluster_id))
    _wait_available(ctx, rds, cluster_id)
    return cluster_id, "d-" + cluster_id[-10:]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyDBCluster refuses a DomainIAMRoleName whose trust policy names only rds.amazonaws.com;
    once IAM's trust names directoryservice.rds.amazonaws.com, the same call reaches the directory.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/postgresql-kerberos-setting-up.html
    """
    ds = ctx.client("ds")
    iam = ctx.client("iam")
    rds = ctx.client("rds")

    trusted = _role(ctx, iam, "directoryservice.rds.amazonaws.com", directory_policy=True)
    untrusted = _role(ctx, iam, "rds.amazonaws.com", directory_policy=True)
    cluster_id, directory_id = _cluster(ctx, rds)
    assert directory_id not in _directory_ids(ds), "the made-up directory id names a directory"
    absent = ("DomainNotFoundFault", f"Requested domain {directory_id} does not exist")

    # Positive control: a role trusted by Directory Service for RDS passes the role validation.
    got = _past_role(rds, cluster_id, directory_id, trusted)
    assert got == absent, f"the directoryservice-trusted role gave {got!r}"

    got = _modify(rds, cluster_id, directory_id, untrusted)
    assert got == ("InvalidParameterCombination", _ROLE_REFUSAL), (
        f"a role trusting only rds.amazonaws.com gave {got!r}"
    )
    after = _describe(rds, cluster_id)
    assert after["DomainMemberships"] == [], (
        f"the refused role left memberships {after['DomainMemberships']!r}"
    )

    iam.update_assume_role_policy(
        RoleName=untrusted, PolicyDocument=_trust("directoryservice.rds.amazonaws.com")
    )
    got = _past_role(rds, cluster_id, directory_id, untrusted)
    assert got == absent, f"the re-trusted role gave {got!r}"
    final = _describe(rds, cluster_id)
    assert final["Status"] == "available", f"cluster status after the refusals {final['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
