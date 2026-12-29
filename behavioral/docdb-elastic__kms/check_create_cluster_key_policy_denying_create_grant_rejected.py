"""create-cluster-key-policy-denying-create-grant-rejected."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-key-policy-denying-create-grant-rejected"
GROUP = "encryption"
SERVICES = ["docdb-elastic", "kms"]

_OWNER = "elasticowner"
_TAG = {"sim2real": CHECK}


def _key_cleanup(kms, key_id):
    """Schedule the key's deletion at the shortest window; a key already pending deletion is done."""

    def _undo():
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code == "KMSInvalidStateException":
                state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
                if state == "PendingDeletion":
                    return
            raise

    return _undo


def _group_cleanup(ec2, group_id):
    """Delete the security group, waiting out the endpoint interfaces a deleted cluster still
    holds for several minutes after it is gone."""

    def _undo():
        deadline = time.monotonic() + 900.0
        delay = 2.0
        while True:
            try:
                ec2.delete_security_group(GroupId=group_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "InvalidGroup.NotFound":
                    return
                if code != "DependencyViolation" or time.monotonic() > deadline:
                    raise
            time.sleep(delay)
            delay = min(delay * 2, 30.0)

    return _undo


def _cluster_named(client, name):
    """The ARN of the elastic cluster called ``name``, or None, paging the whole listing."""
    for page in client.get_paginator("list_clusters").paginate():
        for item in page.get("clusters", []):
            if item["clusterName"] == name:
                return item["clusterArn"]
    return None


def _cluster_cleanup(client, name):
    """Remove a cluster of this name should one exist, waiting until AWS reports it gone."""

    def _undo():
        arn = _cluster_named(client, name)
        if arn is None:
            return
        deadline = time.monotonic() + 1500.0
        pause = 2.0
        while True:
            try:
                client.delete_cluster(clusterArn=arn)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ConflictException" or time.monotonic() > deadline:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
        while time.monotonic() < deadline:
            try:
                client.get_cluster(clusterArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
        raise AssertionError("an elastic cluster created by this check was still present at the teardown deadline")

    return _undo


def _create_in_served_zones(client, subnets, **request):
    """CreateCluster across the network's zones, leaving out each zone the service names as not
    supported; returns the final answer as (response, None) or (None, (code, message))."""
    zones = dict(subnets)
    while True:
        try:
            return client.create_cluster(subnetIds=list(zones.values()), **request), None
        except ClientError as exc:
            err = exc.response["Error"]
            code, message = err.get("Code"), err.get("Message") or ""
        unserved = [z for z in zones if message == f"Availability zone {z} is not supported."]
        if code != "ValidationException" or not unserved or len(zones) <= 2:
            return None, (code, message)
        del zones[unserved[0]]


def _until_refused(kms, key_arn, grantee):
    """(code, message) once a direct CreateGrant is refused; a grant made while the new policy
    propagates is revoked at once, and the attempts stay bounded."""
    delay = 2.0
    for _ in range(10):
        try:
            made = kms.create_grant(KeyId=key_arn, GranteePrincipal=grantee, Operations=["Decrypt"])
        except ClientError as exc:
            err = exc.response["Error"]
            return err.get("Code"), err.get("Message")
        kms.revoke_grant(KeyId=key_arn, GrantId=made["GrantId"])
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("CreateGrant was still accepted after the key policy denied it")


_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _denial_text(head, message):
    """The explicit-deny text ``head`` continued by the console pointer and authorization id that
    ``message`` carries, the only parts no call returns; ``head`` alone when it carries none."""
    pointer = re.search(r"https://\S+/authorization-details/(?P<id>[a-z0-9]{20,40})(?= )", message or "")
    if pointer is None:
        return head
    return (
        f"{head} Go to {pointer[0]} for complete details, or call the GetRequestAuthorizationDetails "
        f"API with the following authorization id: {pointer['id']}"
    )


def _accepted_once_restored(client, subnets, name, request):
    """CreateCluster's answer, repeated a bounded number of times only while the grant is still
    denied as the restored key policy propagates."""
    delay, attempts = 2.0, 1
    accepted, got = _create_in_served_zones(client, subnets, clusterName=name, **request)
    while got is not None and got[0] == "AccessDeniedException" and attempts < 16:
        time.sleep(delay)
        delay, attempts = min(delay * 2, 30.0), attempts + 1
        accepted, got = _create_in_served_zones(client, subnets, clusterName=name, **request)
    return accepted, got


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A key policy that denies kms:CreateGrant makes CreateCluster refuse the key: elastic clusters
    need a grant on a customer key, while the caller may still describe it and encrypt with it;
    with the original policy restored the identical request is accepted.

    Reference: https://docs.aws.amazon.com/documentdb/latest/devguide/elastic-encryption.html
    """
    elastic = ctx.client("docdb-elastic")
    kms = ctx.client("kms")
    ec2 = ctx.client("ec2")
    net = ctx.network()

    key = kms.create_key(
        Description=f"sim2real {CHECK}",
        Tags=[{"TagKey": k, "TagValue": v} for k, v in _TAG.items()],
    )["KeyMetadata"]
    ctx.on_cleanup(_key_cleanup(kms, key["KeyId"]))
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{key['KeyId']}", key["Arn"]), (
        f"unexpected key ARN shape {key['Arn']!r}"
    )
    partition = key["Arn"].split(":")[1]
    account_root = f"arn:{partition}:iam::{ctx.account}:root"
    original = kms.get_key_policy(KeyId=key["Arn"], PolicyName="default")["Policy"]
    kms.put_key_policy(KeyId=key["Arn"], PolicyName="default", Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "OwnAccountAdministers", "Effect": "Allow", "Principal": {"AWS": account_root},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "NoGrants", "Effect": "Deny", "Principal": {"AWS": account_root},
             "Action": "kms:CreateGrant", "Resource": "*"},
        ],
    }))
    # The deny reaches the caller: a direct grant to the elastic clusters principal is refused.
    grantee = f"docdb-elastic.{ctx.region}.amazonaws.com"
    direct = _until_refused(kms, key["Arn"], grantee)
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    denied = (
        f"User: {caller} is not authorized to perform: kms:CreateGrant on resource: {key['Arn']} "
        "with an explicit deny in a resource-based policy."
    )
    assert direct == ("AccessDeniedException", _denial_text(denied, direct[1])), (
        f"a direct CreateGrant should meet the explicit deny with its authorization id, got {direct!r}"
    )
    # The rest of the key stays usable for the caller: it still describes and encrypts.
    described = kms.describe_key(KeyId=key["Arn"])["KeyMetadata"]
    assert (described["Arn"], described["KeyState"]) == (key["Arn"], "Enabled"), (
        f"the key should still describe as Enabled, got {described!r}"
    )
    sealed = kms.encrypt(KeyId=key["Arn"], Plaintext=b"probe")
    assert sealed["KeyId"] == key["Arn"], f"encrypt under the key failed: {sealed!r}"

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"),
        Description="sim2real elastic cluster group, no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": k, "Value": v} for k, v in _TAG.items()]}],
    )["GroupId"]
    ctx.on_cleanup(_group_cleanup(ec2, group_id))

    request = dict(
        authType="PLAIN_TEXT",
        adminUserName=_OWNER,
        adminUserPassword="Pw" + secrets.token_hex(12),
        shardCapacity=2,
        shardCount=1,
        shardInstanceCount=1,
        vpcSecurityGroupIds=[group_id],
        kmsKeyId=key["Arn"],
        tags=dict(_TAG),
    )
    name = ctx.unique_name("sim2real-xsvc-nogrant-").lower()
    ctx.on_cleanup(_cluster_cleanup(elastic, name))
    accepted, got = _create_in_served_zones(elastic, net.subnets, clusterName=name, **request)
    assert accepted is None, f"CreateCluster accepted a key whose policy denies CreateGrant: {accepted!r}"
    # The refusal relays KMS's denial of the grant the cluster needs, then KMS's own request id.
    request_id = re.search(rf"Request ID: (?P<id>{_UUID}); Proxy: null\)$", got[1] or "")
    relayed = (
        f"{_denial_text(denied, got[1])} (Service: AWSKMS; Status Code: 400; Error Code: "
        f"AccessDeniedException; Request ID: {request_id['id'] if request_id else None}; Proxy: null)"
    )
    assert got == ("AccessDeniedException", relayed), (
        f"CreateCluster with a key whose policy denies CreateGrant: expected KMS's explicit-deny "
        f"refusal relayed, got {got!r}"
    )

    assert _cluster_named(elastic, name) is None, (
        "a refused CreateCluster still left a cluster under the requested name"
    )
    leftover = kms.list_grants(KeyId=key["Arn"])["Grants"]
    assert leftover == [], f"the refused CreateCluster still left grants on the key: {leftover!r}"

    # With the original key policy back, the identical request is accepted.
    kms.put_key_policy(KeyId=key["Arn"], PolicyName="default", Policy=original)
    accepted, got = _accepted_once_restored(elastic, net.subnets, name, request)
    assert got is None, f"CreateCluster with the key's original policy restored was refused: {got!r}"
    assert accepted["cluster"]["clusterName"] == name and accepted["cluster"]["status"] in ("CREATING", "ACTIVE"), (
        f"the accepted cluster should be {name!r} and creating, got {accepted['cluster']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
