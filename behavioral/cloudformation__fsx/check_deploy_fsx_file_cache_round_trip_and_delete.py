"""deploy-fsx-file-cache-round-trip-and-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-fsx-file-cache-round-trip-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "fsx"]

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


# ---- Check-specific: the template, then run(). ----

_RUN_BUDGET_S = 1650.0  # one deadline for the cache's create and its delete together
_POLL_CAP_S = 15.0  # back-off ceiling: a cache takes minutes, so reads stay few
_CACHE_GONE = "FileCacheNotFound"
_GONE_HEAD, _GONE_TAIL = "The cache with cache ID '", "' does not exist."
# The id forms the fsx model declares for FileCacheId, VpcId, SubnetId and SecurityGroupId.
_ID_FORMS = {"CacheId": r"fc-[0-9a-f]{8,}", "NetRef": r"vpc-[0-9a-f]{8,}",
             "SubnetRef": r"subnet-[0-9a-f]{8,}", "SgRef": r"sg-[0-9a-f]{8,}"}
_MAINTENANCE = "6:09:30"


def _settle(cf, stack_id, terminal, deadline):
    """DescribeStacks, backing off from 2 s, until a status in ``terminal``; return it."""
    pause = 2.0
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} at its deadline")
        time.sleep(pause)
        pause = min(pause * 1.5, _POLL_CAP_S)


def _cache_template(label):
    """A private VPC, one subnet, a Lustre-port security group and a 1.2 TiB cache in it."""
    sg = {"Ref": "CacheSg"}
    lustre_rules = {
        f"Lustre{lo}": {"Type": "AWS::EC2::SecurityGroupIngress", "Properties": {
            "GroupId": sg, "SourceSecurityGroupId": sg, "IpProtocol": "tcp",
            "FromPort": lo, "ToPort": hi, "Description": "cache servers talk to each other",
        }} for lo, hi in ((988, 988), (1018, 1023))
    }
    resources = {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.83.0.0/16"}},
        "NetSubnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.83.4.0/24",
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
        }},
        "CacheSg": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": "sim2real file cache servers", "VpcId": {"Ref": "Net"},
        }},
        **lustre_rules,
        "Cache": {"Type": "AWS::FSx::FileCache",
                  "DependsOn": sorted(lustre_rules),
                  "Properties": {
                      "FileCacheType": "LUSTRE",
                      "FileCacheTypeVersion": "2.12",
                      "StorageCapacity": 1200,
                      "SubnetIds": [{"Ref": "NetSubnet"}],
                      "SecurityGroupIds": [sg],
                      "LustreConfiguration": {
                          "DeploymentType": "CACHE_1",
                          "PerUnitStorageThroughput": 1000,
                          "MetadataConfiguration": {"StorageCapacity": 2400},
                          "WeeklyMaintenanceStartTime": _MAINTENANCE,
                      },
                      "Tags": [{"Key": "sim2real-cache", "Value": label}],
                  }},
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {
            "CacheRef": {"Value": {"Ref": "Cache"}},
            "CacheId": {"Value": {"Fn::GetAtt": ["Cache", "FileCacheId"]}},
            "CacheArn": {"Value": {"Fn::GetAtt": ["Cache", "ResourceARN"]}},
            "CacheDns": {"Value": {"Fn::GetAtt": ["Cache", "DNSName"]}},
            "CacheMount": {"Value": {"Fn::GetAtt": ["Cache", "LustreConfiguration.MountName"]}},
            "CacheVpc": {"Value": {"Fn::GetAtt": ["Cache", "VpcId"]}},
            "NetRef": {"Value": {"Ref": "Net"}},
            "SubnetRef": {"Value": {"Ref": "NetSubnet"}},
            "SgRef": {"Value": sg},
        },
    })


def _all_caches(fsx):
    """Every cache DescribeFileCaches lists, following NextToken (botocore has no paginator)."""
    caches, kw = [], {}
    while True:
        page = fsx.describe_file_caches(**kw)
        caches.extend(page["FileCaches"])
        if not page.get("NextToken"):
            return caches
        kw = {"NextToken": page["NextToken"]}


def _gone(problems, label, exc, cache_id):
    """Note ``label`` unless the refusal is FileCacheNotFound and its message names ``cache_id``."""
    err = exc.response["Error"]
    code, msg = err.get("Code"), err.get("Message") or ""
    if code != _CACHE_GONE:
        problems.append(f"{label}: code {code!r}, expected {_CACHE_GONE!r}")
    if not (msg.startswith(_GONE_HEAD) and msg.endswith(_GONE_TAIL) and cache_id in msg):
        problems.append(f"{label}: message {msg!r} does not name the deleted cache's id")


def _mismatch(problems, account, label, got, want):
    """Note ``label`` when ``got != want``, the account masked in the note."""
    if got != want:
        problems.append(f"{label}: got {got!r}, expected {want!r}".replace(account, "<account>"))


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation FSx file cache reads back through FSx with every templated property.

    Ref and GetAtt values equal what DescribeFileCaches lists, its ENIs carry the template's
    security group, and once the stack is deleted FSx answers FileCacheNotFound for its id.
    """
    cf = ctx.client("cloudformation")
    fsx = ctx.client("fsx")
    ec2 = ctx.client("ec2")
    deadline = time.monotonic() + _RUN_BUDGET_S
    stack = ctx.unique_name("sim2real-cfnfc-rt-")

    stack_id = create_stack(ctx, cf, stack, _cache_template(stack))
    status = _settle(cf, stack_id, _TERMINAL, deadline)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    problems = []

    # The cache is found in FSx's own paginated list, never only by a read keyed by the Ref.
    malformed = {k: out.get(k) for k, form in _ID_FORMS.items()
                 if not re.fullmatch(form, out.get(k) or "")}
    assert not malformed, f"stack outputs not in their model id form: {malformed!r}"
    cache_id = out["CacheId"]
    listed = [c for c in until(lambda: _all_caches(fsx),
                               lambda cs: any(c["FileCacheId"] == cache_id for c in cs))
              if c["FileCacheId"] == cache_id]
    assert len(listed) == 1, f"DescribeFileCaches lists {len(listed)} caches for the GetAtt id"
    cache = listed[0]
    arn = f"arn:{partition}:fsx:{ctx.region}:{ctx.account}:file-cache/{cache_id}"
    _mismatch(problems, ctx.account, "Ref (the type's primary identifier, its ARN)", out["CacheRef"], arn)
    _mismatch(problems, ctx.account, "ResourceARN (GetAtt, FSx, documented form)",
              (out["CacheArn"], cache["ResourceARN"]), (arn, arn))
    _mismatch(problems, ctx.account, "DNSName GetAtt", out["CacheDns"], cache["DNSName"])
    _mismatch(problems, ctx.account, "MountName GetAtt", out["CacheMount"],
              cache["LustreConfiguration"]["MountName"])
    _mismatch(problems, ctx.account, "VpcId (GetAtt, FSx)", (out["CacheVpc"], cache["VpcId"]),
              (out["NetRef"], out["NetRef"]))
    _mismatch(problems, ctx.account, "properties", {
        k: cache.get(k) for k in ("FileCacheType", "FileCacheTypeVersion", "StorageCapacity",
                                  "SubnetIds", "Lifecycle")
    }, {"FileCacheType": "LUSTRE", "FileCacheTypeVersion": "2.12", "StorageCapacity": 1200,
        "SubnetIds": [out["SubnetRef"]], "Lifecycle": "AVAILABLE"})
    lustre = cache["LustreConfiguration"]
    _mismatch(problems, ctx.account, "LustreConfiguration", {
        k: lustre.get(k) for k in ("DeploymentType", "PerUnitStorageThroughput",
                                   "MetadataConfiguration", "WeeklyMaintenanceStartTime")
    }, {"DeploymentType": "CACHE_1", "PerUnitStorageThroughput": 1000,
        "MetadataConfiguration": {"StorageCapacity": 2400},
        "WeeklyMaintenanceStartTime": _MAINTENANCE})
    tag_list = fsx.list_tags_for_resource(ResourceARN=cache["ResourceARN"])["Tags"]
    _mismatch(problems, ctx.account, "tags", {t["Key"]: t["Value"] for t in tag_list},
              {"sim2real": stack, "sim2real-cache": stack})

    # SecurityGroupIds is write-only on the type: the cache's own interfaces carry it.
    enis = paginate(ec2, "describe_network_interfaces", "NetworkInterfaces",
                    NetworkInterfaceIds=cache["NetworkInterfaceIds"])
    _mismatch(problems, ctx.account, "ENI security groups",
              sorted({g["GroupId"] for e in enis for g in e["Groups"]}), [out["SgRef"]])
    _mismatch(problems, ctx.account, "ENI subnets", sorted({e["SubnetId"] for e in enis}), [out["SubnetRef"]])
    assert enis, "the cache lists no network interfaces"

    cf.delete_stack(StackName=stack_id)
    status = _settle(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, deadline)
    assert status == "DELETE_COMPLETE", f"stack delete ended {status!r}"
    left = until(lambda: [c for c in _all_caches(fsx) if c["FileCacheId"] == cache_id],
                 lambda cs: not cs)
    _mismatch(problems, ctx.account, "listed after stack delete", left, [])
    try:
        fsx.describe_file_caches(FileCacheIds=[cache_id])
        problems.append("DescribeFileCaches by id still answers after the stack delete")
    except ClientError as exc:
        _gone(problems, "DescribeFileCaches after delete", exc, cache_id)
    try:
        fsx.update_file_cache(FileCacheId=cache_id,
                              LustreConfiguration={"WeeklyMaintenanceStartTime": "2:03:00"})
        problems.append("UpdateFileCache on the deleted id succeeded")
    except ClientError as exc:
        _gone(problems, "UpdateFileCache after delete", exc, cache_id)
    assert not problems, "; ".join(problems)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
