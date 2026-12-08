"""deploy-cfn-kro-capability-installs-crd-reads-back-then-child-and-stack-delete."""
from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-kro-capability-installs-crd-reads-back-then-child-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "eks"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_GONE = ("ResourceNotFoundException", "The requested resource does not exist.")
_KRO_CRD = "resourcegraphdefinitions.kro.run"


def _trust(service):
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service},
        "Action": ["sts:AssumeRole", "sts:TagSession"] if service.startswith("capabilities.")
        else "sts:AssumeRole"}]}


def _estate(cluster_name, capability_name, subnet_ids, cidrs, with_capability=True):
    """An API-auth cluster whose public endpoint admits only the runner, and its KRO capability."""
    resources = {
        "ControlPlaneRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": _trust("eks.amazonaws.com"),
            "ManagedPolicyArns": [
                {"Fn::Sub": "arn:${AWS::Partition}:iam::aws:policy/AmazonEKSClusterPolicy"}],
        }},
        "KroRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": _trust("capabilities.eks.amazonaws.com"),
        }},
        "Cluster": {"Type": "AWS::EKS::Cluster", "Properties": {
            "Name": cluster_name,
            "RoleArn": {"Fn::GetAtt": ["ControlPlaneRole", "Arn"]},
            "ResourcesVpcConfig": {"SubnetIds": subnet_ids, "EndpointPublicAccess": True,
                                   "EndpointPrivateAccess": False, "PublicAccessCidrs": cidrs},
            "AccessConfig": {"AuthenticationMode": "API",
                             "BootstrapClusterCreatorAdminPermissions": True},
        }},
    }
    outputs = {"KroRoleArn": {"Value": {"Fn::GetAtt": ["KroRole", "Arn"]}}}
    if with_capability:
        resources["Kro"] = {"Type": "AWS::EKS::Capability", "Properties": {
            "ClusterName": {"Ref": "Cluster"},
            "CapabilityName": capability_name,
            "Type": "KRO",
            "RoleArn": {"Fn::GetAtt": ["KroRole", "Arn"]},
            "DeletePropagationPolicy": "RETAIN",
            "Tags": [{"Key": "sim2real-capability", "Value": capability_name}],
        }}
        outputs.update({
            "KroRef": {"Value": {"Ref": "Kro"}},
            "KroArn": {"Value": {"Fn::GetAtt": ["Kro", "Arn"]}},
            "KroVersion": {"Value": {"Fn::GetAtt": ["Kro", "Version"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _named(eks, cluster_name, capability_name):
    """The ListCapabilities summaries, every page, that carry ``capability_name``."""
    return [s for s in paginate(eks, "list_capabilities", "capabilities", clusterName=cluster_name)
            if s["capabilityName"] == capability_name]


def _bearer(ctx, cluster_name):
    """A Kubernetes bearer token: GetCallerIdentity presigned for the STS endpoint, naming the cluster."""
    from botocore.auth import SigV4QueryAuth
    from botocore.awsrequest import AWSRequest

    sts_url = ctx.service_url(f"https://sts.{ctx.region}.amazonaws.com")
    request = AWSRequest(method="GET",
                         url=f"{sts_url}/?Action=GetCallerIdentity&Version=2011-06-15",
                         headers={"x-k8s-aws-id": cluster_name})
    frozen = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    SigV4QueryAuth(frozen, "sts", ctx.region, expires=60).add_auth(request)
    return "k8s-aws-v1." + base64.urlsafe_b64encode(request.url.encode()).decode().rstrip("=")


def _kubectl(ctx, cluster, workdir, *args):
    """Run one kubectl command against ``cluster`` with a freshly minted token."""
    server = {"server": ctx.endpoint_url(cluster["endpoint"])}
    if ctx.http_verify is False:
        server["insecure-skip-tls-verify"] = True
    else:
        ca = base64.b64decode(cluster["certificateAuthority"]["data"])
        if isinstance(ctx.http_verify, str):
            with open(ctx.http_verify, "rb") as fh:
                ca = ca.rstrip(b"\n") + b"\n" + fh.read()
        server["certificate-authority-data"] = base64.b64encode(ca).decode()
    kubeconfig = os.path.join(workdir, "config.json")
    with open(kubeconfig, "w") as fh:
        json.dump({
            "apiVersion": "v1", "kind": "Config", "current-context": "run",
            "clusters": [{"name": "eks", "cluster": server}],
            "users": [{"name": "me", "user": {"token": _bearer(ctx, cluster["name"])}}],
            "contexts": [{"name": "run", "context": {"cluster": "eks", "user": "me"}}],
        }, fh)
    env = dict(ctx.subprocess_env(), KUBECONFIG=kubeconfig)
    return subprocess.run(["kubectl", *args], env=env, capture_output=True, text=True,
                          timeout=60)


def _crd_group(ctx, cluster, workdir, timeout_s=600.0):
    """Poll kubectl until the KRO CRD answers; return its spec.group (backoff from 2 s)."""
    deadline, pause = time.monotonic() + timeout_s, 2.0
    while True:
        proc = _kubectl(ctx, cluster, workdir, "get", "crd", _KRO_CRD,
                        "-o", "jsonpath={.spec.group}")
        if proc.returncode == 0:
            return proc.stdout.strip()
        if time.monotonic() + pause > deadline:
            raise AssertionError(
                f"kubectl get crd {_KRO_CRD} kept failing: rc={proc.returncode} "
                f"{proc.stderr.strip()[-300:]!r}"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _own_tags(tag_map):
    return {k: v for k, v in (tag_map or {}).items() if not k.startswith("aws:")}


# An EKS cluster and capability provision for many minutes, so the check deploys one stack.
@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "concern:deploy",
      "concern:representation", "depends:aws-managed-policy:AmazonEKSClusterPolicy", "dp:native",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A CloudFormation KRO capability turns ACTIVE, reads back through EKS and installs its CRD.

    Dropping it in an update removes the capability while the cluster stays ACTIVE, and deleting
    the stack removes the cluster it declared.
    """
    from fidelity_tests_runner import require_tools

    require_tools("kubectl")
    cf = ctx.client("cloudformation")
    eks = ctx.client("eks")
    subnet_ids = list(ctx.network().subnet_ids)
    cidrs = list(ctx.ingress_cidrs())
    stack = ctx.unique_name("sim2real-xsvc-cfnkro-")
    cluster_name = ctx.unique_name("sim2real-xsvc-cfnkro-cl-")
    capability = ctx.unique_name("sim2real-xsvc-cfnkro-cap-")

    stack_id = create_stack(ctx, cf, stack, _estate(cluster_name, capability, subnet_ids, cidrs),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=1500.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]

    # Ref and GetAtt Arn against the cluster's own fully paged ListCapabilities.
    listed = until(lambda: _named(eks, cluster_name, capability), bool)
    assert [s["arn"] for s in listed] == [out["KroRef"]] == [out["KroArn"]], (
        f"ListCapabilities arns {[s['arn'] for s in listed]!r}, Ref {out['KroRef']!r}, "
        f"GetAtt Arn {out['KroArn']!r}"
    )
    cap = until(lambda: eks.describe_capability(clusterName=cluster_name,
                                                capabilityName=capability)["capability"],
                lambda c: c["status"] != "CREATING", timeout_s=600.0)
    got = (cap["status"], cap["arn"], cap["capabilityName"], cap["clusterName"], cap["type"],
           cap["roleArn"], cap["deletePropagationPolicy"], cap["version"],
           _own_tags(cap.get("tags")))
    want = ("ACTIVE", out["KroArn"], capability, cluster_name, "KRO", out["KroRoleArn"],
            "RETAIN", out["KroVersion"], {"sim2real": stack, "sim2real-capability": capability})
    assert got == want, f"DescribeCapability {got!r}, expected {want!r}"

    # The capability grants its role cluster access through an EKS access entry.
    kro_policy = f"arn:{partition}:eks::aws:cluster-access-policy/AmazonEKSKROPolicy"
    granted = until(lambda: {p["policyArn"] for p in paginate(
        eks, "list_associated_access_policies", "associatedAccessPolicies",
        clusterName=cluster_name, principalArn=out["KroRoleArn"])},
        lambda arns: kro_policy in arns)
    assert kro_policy in granted, f"capability role access policies {sorted(granted)!r}"

    # The capability's use: the Kubernetes API now serves the KRO ResourceGraphDefinition CRD.
    cluster = eks.describe_cluster(name=cluster_name)["cluster"]
    with tempfile.TemporaryDirectory(prefix="sim2real-kro-") as workdir:
        group = _crd_group(ctx, cluster, workdir)
    assert group == "kro.run", f"CRD {_KRO_CRD} reports group {group!r}"

    # Child first: an update dropping the capability deletes it while the cluster answers.
    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_IAM"], TemplateBody=_estate(
        cluster_name, capability, subnet_ids, cidrs, with_capability=False))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", f"capability-removing update ended {status!r}"
    until_raises(lambda: eks.describe_capability(clusterName=cluster_name,
                                                 capabilityName=capability))
    expect_error(lambda: eks.describe_capability(clusterName=cluster_name,
                                                 capabilityName=capability), *_GONE)
    remaining = until(lambda: _named(eks, cluster_name, capability), lambda r: r == [])
    assert remaining == [], f"ListCapabilities still lists the capability: {remaining!r}"
    state = eks.describe_cluster(name=cluster_name)["cluster"]["status"]
    assert state == "ACTIVE", f"cluster is {state!r} after its capability was removed"

    # The stack delete takes the cluster it declared with it.
    delete_stack(cf, stack_id)
    until_raises(lambda: eks.describe_cluster(name=cluster_name))
    expect_error(lambda: eks.describe_cluster(name=cluster_name),
                 "ResourceNotFoundException", f"No cluster found for name: {cluster_name}.")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
