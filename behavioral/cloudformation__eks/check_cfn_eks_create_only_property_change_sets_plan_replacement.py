"""cfn-eks-create-only-property-change-sets-plan-replacement."""
from __future__ import annotations

import copy
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-eks-create-only-property-change-sets-plan-replacement"
GROUP = "deploy"
SERVICES = ["cloudformation", "eks"]

_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_LABEL = "cfn-eks-create-only"


def _remaining(ctx, fallback_s: float) -> float:
    left = ctx.time_left()
    return fallback_s if left is None else left


def _eks_role(ctx, iam) -> str:
    role = ctx.unique_name("sim2real-cfneks-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "eks.amazonaws.com"},
                "Action": ["sts:AssumeRole", "sts:TagSession"],
            }
        ],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Role"]["Arn"]

    def unwind() -> None:
        for step in (
            lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_POLICY),
            lambda: iam.delete_role(RoleName=role),
        ):
            try:
                step()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise

    ctx.on_cleanup(unwind)
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:role/" + re.escape(role), arn), (
        f"CreateRole returned {arn!r}"
    )
    iam.attach_role_policy(RoleName=role, PolicyArn=_POLICY)
    # IAM exposes no propagation signal; this fixed pause is the only allowance for the new role
    # to become assumable before the stack's cluster uses it.
    time.sleep(10)  # fixed-wait: IAM propagation of a new role before EKS assumes it
    return arn


def _own_key(ctx, kms) -> str:
    key = kms.create_key(
        Description="sim2real key named only in an unexecuted change set",
        Tags=[{"TagKey": "sim2real", "TagValue": _LABEL}],
    )["KeyMetadata"]
    ctx.on_cleanup(
        lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7)
    )
    assert re.fullmatch(r"arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key/[0-9a-f-]+", key["Arn"]), (
        f"CreateKey returned {key['Arn']!r}"
    )
    return key["Arn"]


def _stack_status(cfn, stack: str) -> str | None:
    try:
        return cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return None
        raise


def _await_stack(ctx, cfn, stack: str, done: set[str], cap_s: float) -> str | None:
    """Poll the stack until its status is terminal (a ``*_COMPLETE`` or ``*_FAILED``) or gone."""
    end = time.monotonic() + min(cap_s, _remaining(ctx, cap_s))
    pause = 2.0
    while True:
        status = _stack_status(cfn, stack)
        if status is None or status in done or status.endswith("_FAILED") or (
            status.endswith("_COMPLETE") and "IN_PROGRESS" not in status
        ):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stack {stack} was still {status!r} when its budget ran out")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _remove_stack(ctx, cfn, stack: str) -> None:
    if _stack_status(cfn, stack) is None:
        return
    cfn.delete_stack(StackName=stack)
    status = _await_stack(ctx, cfn, stack, {"DELETE_COMPLETE"}, 1500.0)
    if status not in (None, "DELETE_COMPLETE"):
        raise AssertionError(f"stack {stack} delete ended in {status!r}")


def _plan(ctx, cfn, stack: str, name: str, body: dict) -> dict[str, dict]:
    """Create an UPDATE change set, wait for it, and map logical id to its resource change."""
    cs = cfn.create_change_set(
        StackName=stack,
        ChangeSetName=name,
        ChangeSetType="UPDATE",
        TemplateBody=json.dumps(body),
    )["Id"]
    end = time.monotonic() + min(300.0, _remaining(ctx, 300.0))
    while True:
        desc = cfn.describe_change_set(StackName=stack, ChangeSetName=cs)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > end:
            raise AssertionError(f"change set {name} stayed {desc['Status']!r}")
        time.sleep(2)
    assert desc["Status"] == "CREATE_COMPLETE", (
        f"change set {name} ended {desc['Status']!r} ({desc.get('ExecutionStatus')!r})"
    )
    changes = {
        c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"] for c in desc["Changes"]
    }
    cfn.delete_change_set(StackName=stack, ChangeSetName=cs)
    return changes


def _recreated_by(change: dict) -> set[str]:
    return {
        d["Target"]["Name"]
        for d in change.get("Details", [])
        if d["Target"].get("Attribute") == "Properties"
        and d["Target"].get("RequiresRecreation") == "Always"
    }


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:representation",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "plane:control",
)
def run(ctx) -> None:
    """On a deployed EKS stack, a change set adding EncryptionConfig or OutpostConfig replaces the
    cluster and one renaming a CertificateAuthority's ClusterName replaces it; a tag edit does not.
    """
    cfn = ctx.client("cloudformation")
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    subnets = ctx.network().subnet_ids[:2]
    assert len(subnets) == 2, f"two subnets are needed, the network has {subnets!r}"

    key_arn = _own_key(ctx, kms)
    role_arn = _eks_role(ctx, iam)
    cluster = ctx.unique_name("sim2real-cfneks-")
    base = {
        "Resources": {
            "Cluster": {
                "Type": "AWS::EKS::Cluster",
                "Properties": {
                    "Name": cluster,
                    "RoleArn": role_arn,
                    "ResourcesVpcConfig": {"SubnetIds": subnets},
                    "BootstrapSelfManagedAddons": False,
                    "Tags": [{"Key": "sim2real", "Value": _LABEL}],
                },
            },
            "Authority": {
                "Type": "AWS::EKS::CertificateAuthority",
                "Properties": {"ClusterName": {"Ref": "Cluster"}},
            },
        }
    }
    stack = ctx.unique_name("sim2real-cfneks-stack-")
    stack_id = cfn.create_stack(
        StackName=stack,
        TemplateBody=json.dumps(base),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(ctx, cfn, stack))
    assert re.fullmatch(
        r"arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{12}:stack/" + re.escape(stack) + r"/[0-9a-f-]+",
        stack_id,
    ), f"CreateStack returned {stack_id!r}"
    status = _await_stack(ctx, cfn, stack, {"CREATE_COMPLETE"}, max(60.0, _remaining(ctx, 1700.0) - 900.0))
    assert status == "CREATE_COMPLETE", f"the stack ended {status!r}"

    authority_id = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Authority")[
        "StackResourceDetail"
    ]["PhysicalResourceId"]
    owned = {
        c["id"]
        for c in eks.list_certificate_authorities(clusterName=cluster)["certificateAuthorities"]
    }
    assert any(authority_id.endswith(i) for i in owned), (
        f"the stack's certificate authority is not among the cluster's {len(owned)} authorities"
    )

    tagged = copy.deepcopy(base)
    tagged["Resources"]["Cluster"]["Properties"]["Tags"].append({"Key": "tier", "Value": "edit"})
    control = _plan(ctx, cfn, stack, "tag-edit", tagged)
    assert sorted(control) == ["Cluster"], f"a tag edit plans changes to {sorted(control)!r}"
    assert (control["Cluster"]["Action"], control["Cluster"]["Replacement"]) == ("Modify", "False"), (
        f"a tag edit plans {control['Cluster']['Action']!r} with replacement "
        f"{control['Cluster']['Replacement']!r}"
    )

    encrypted = copy.deepcopy(base)
    encrypted["Resources"]["Cluster"]["Properties"]["EncryptionConfig"] = [
        {"Provider": {"KeyArn": key_arn}, "Resources": ["secrets"]}
    ]
    enc = _plan(ctx, cfn, stack, "encryption", encrypted)["Cluster"]
    assert (enc["Action"], enc["Replacement"]) == ("Modify", "True"), (
        f"adding EncryptionConfig plans {enc['Action']!r} with replacement {enc['Replacement']!r}"
    )
    assert _recreated_by(enc) == {"EncryptionConfig"}, (
        f"adding EncryptionConfig names recreating properties {sorted(_recreated_by(enc))!r}"
    )

    partition = role_arn.split(":", 2)[1]
    outposted = copy.deepcopy(base)
    outposted["Resources"]["Cluster"]["Properties"]["OutpostConfig"] = {
        "OutpostArns": [f"arn:{partition}:outposts:{ctx.region}:{ctx.account}:outpost/op-0123456789abcdef0"],
        "ControlPlaneInstanceType": "m5.large",
    }
    out = _plan(ctx, cfn, stack, "outpost", outposted)["Cluster"]
    assert (out["Action"], out["Replacement"]) == ("Modify", "True"), (
        f"adding OutpostConfig plans {out['Action']!r} with replacement {out['Replacement']!r}"
    )
    assert _recreated_by(out) == {"OutpostConfig"}, (
        f"adding OutpostConfig names recreating properties {sorted(_recreated_by(out))!r}"
    )

    moved = copy.deepcopy(base)
    moved["Resources"]["Authority"]["Properties"]["ClusterName"] = ctx.unique_name("sim2real-other-")
    ca = _plan(ctx, cfn, stack, "authority-cluster", moved)
    assert sorted(ca) == ["Authority"], f"renaming ClusterName plans changes to {sorted(ca)!r}"
    assert (ca["Authority"]["Action"], ca["Authority"]["Replacement"]) == ("Modify", "True"), (
        f"renaming ClusterName plans {ca['Authority']['Action']!r} with replacement "
        f"{ca['Authority']['Replacement']!r}"
    )
    assert _recreated_by(ca["Authority"]) == {"ClusterName"}, (
        f"renaming ClusterName names recreating properties {sorted(_recreated_by(ca['Authority']))!r}"
    )

    assert _stack_status(cfn, stack) == "CREATE_COMPLETE", "planning change sets moved the stack"
    live = eks.describe_cluster(name=cluster)["cluster"]
    assert not live.get("encryptionConfig"), (
        f"an unexecuted change set changed the cluster: encryptionConfig={live.get('encryptionConfig')!r}"
    )

    _remove_stack(ctx, cfn, stack)
    try:
        eks.describe_cluster(name=cluster)
    except ClientError as exc:
        gone = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("the cluster is still described after its stack was deleted")
    assert gone == ("ResourceNotFoundException", f"No cluster found for name: {cluster}."), (
        f"DescribeCluster after the stack delete answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
