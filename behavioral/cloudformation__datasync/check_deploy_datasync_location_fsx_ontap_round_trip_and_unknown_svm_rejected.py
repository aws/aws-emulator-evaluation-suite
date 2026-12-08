"""deploy-datasync-location-fsx-ontap-round-trip-and-unknown-svm-rejected."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-datasync-location-fsx-ontap-round-trip-and-unknown-svm-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "datasync"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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



def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


# ---- Check-specific: the template, then run(). ----

# First-generation single-AZ ONTAP minimums: 1 TiB of SSD and 128 MBps of throughput.
_ONTAP_SSD_GIB = 1024
_ONTAP_MBPS = 128
# NFS to an ONTAP SVM uses TCP 111, 635 and 2049 (DataSync FSx for ONTAP location guide).
_NFS_PORTS = (111, 635, 2049)
_STACK_CREATE_S = 3300.0
_STACK_DELETE_S = 2700.0
# Well formed, under the stack's own file system, and never minted by FSx.
_ABSENT_SVM_ID = "svm-0f0f0f0f0f0f0f0f0"


def _unknown_svm_refusal(masked_svm_arn):
    """The handler reason DataSync gives for an SVM ARN FSx does not know, account masked."""
    return (
        f"Invalid request provided: Invalid FSx for ONTAP SVM, ARN:{masked_svm_arn}, reason: "
        "FSx for ONTAP SVM doesn't exist (Service: DataSync, Status Code: 400, "
        "Request ID: <id>) (SDK Attempt Count: <n>)",
        "InvalidRequest",
    )


def _ontap_network_and_storage(svm_name):
    """VPC, one subnet, a self-referencing NFS group, an ONTAP file system and its SVM."""
    res = {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.163.0.0/16"}},
        "NetSubnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"},
            "CidrBlock": "10.163.8.0/24",
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
        }},
        "NfsGroup": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": "sim2real ontap nfs peers",
            "VpcId": {"Ref": "Net"},
        }},
        "Ontap": {"Type": "AWS::FSx::FileSystem", "Properties": {
            "FileSystemType": "ONTAP",
            "StorageCapacity": _ONTAP_SSD_GIB,
            "SubnetIds": [{"Ref": "NetSubnet"}],
            "SecurityGroupIds": [{"Ref": "NfsGroup"}],
            "OntapConfiguration": {
                "DeploymentType": "SINGLE_AZ_1",
                "ThroughputCapacity": _ONTAP_MBPS,
                "AutomaticBackupRetentionDays": 0,
            },
        }},
        "Svm": {"Type": "AWS::FSx::StorageVirtualMachine", "Properties": {
            "FileSystemId": {"Ref": "Ontap"},
            "Name": svm_name,
            "RootVolumeSecurityStyle": "UNIX",
        }},
    }
    rules = []
    for port in _NFS_PORTS:
        logical = f"NfsPeer{port}"
        res[logical] = {"Type": "AWS::EC2::SecurityGroupIngress", "Properties": {
            "GroupId": {"Fn::GetAtt": ["NfsGroup", "GroupId"]},
            "SourceSecurityGroupId": {"Fn::GetAtt": ["NfsGroup", "GroupId"]},
            "IpProtocol": "tcp", "FromPort": port, "ToPort": port,
        }}
        rules.append(logical)
    res["Ontap"]["DependsOn"] = rules
    return res


def _location(svm_arn, sg_arn, label):
    return {"Type": "AWS::DataSync::LocationFSxONTAP", "Properties": {
        "StorageVirtualMachineArn": svm_arn,
        "SecurityGroupArns": [sg_arn],
        "Protocol": {"NFS": {"MountOptions": {"Version": "NFS3"}}},
        "Tags": [{"Key": "sim2real-ontap-loc", "Value": label}],
    }}


def _control_template(svm_name, label):
    res = _ontap_network_and_storage(svm_name)
    res["OntapLocation"] = _location(
        {"Fn::GetAtt": ["Svm", "ResourceARN"]},
        {"Fn::Sub": "arn:${AWS::Partition}:ec2:${AWS::Region}:${AWS::AccountId}"
                    ":security-group/${NfsGroup.GroupId}"},
        label,
    )
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": res,
        "Outputs": {
            "GroupId": {"Value": {"Fn::GetAtt": ["NfsGroup", "GroupId"]}},
            "FileSystemId": {"Value": {"Ref": "Ontap"}},
            "FileSystemArn": {"Value": {"Fn::GetAtt": ["Ontap", "ResourceARN"]}},
            "SvmArn": {"Value": {"Fn::GetAtt": ["Svm", "ResourceARN"]}},
            "Loc": {"Value": {"Ref": "OntapLocation"}},
            "LocArn": {"Value": {"Fn::GetAtt": ["OntapLocation", "LocationArn"]}},
            "LocUri": {"Value": {"Fn::GetAtt": ["OntapLocation", "LocationUri"]}},
            "LocFsArn": {"Value": {"Fn::GetAtt": ["OntapLocation", "FsxFilesystemArn"]}},
        },
    })


def _lone_location_template(svm_arn, sg_arn, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"OntapLocation": _location(svm_arn, sg_arn, label)},
    })


def _own_tags(ds, arn):
    rows = paginate(ds, "list_tags_for_resource", "Tags", ResourceArn=arn)
    return sorted((t["Key"], t["Value"]) for t in rows if not t["Key"].startswith("aws:"))


def _locations_by_uri(ds, uri):
    rows = paginate(ds, "list_locations", "Locations",
                    Filters=[{"Name": "LocationUri", "Values": [uri], "Operator": "Equals"}])
    return [r["LocationArn"] for r in rows]


# A deploy check: the ONTAP file system and SVM take most of an hour to create and delete.
@tags("axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's DataSync LocationFSxONTAP reads back through DataSync and is gone after delete.

    Beside it, a location naming an SVM its file system does not hold is refused and none is made.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-datasync-locationfsxontap.html
    """
    cf = ctx.client("cloudformation")
    ds = ctx.client("datasync")
    stack = ctx.unique_name("sim2real-cfnontaploc-")
    label = ctx.unique_name("sim2real-ontaploc-")
    svm_name = ctx.unique_name("sim2real_svm_").replace("-", "_")

    stack_id = create_stack(ctx, cf, stack, _control_template(svm_name, label))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_CREATE_S)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    sg_arn = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:security-group/{out['GroupId']}"
    loc = out["Loc"]

    # The Ref is the one location an independent, filtered listing finds at the GetAtt URI.
    listed = until(lambda: _locations_by_uri(ds, out["LocUri"]), bool)
    assert listed == [loc], f"ListLocations at {out['LocUri']!r} gives {listed!r}, Ref {loc!r}"
    assert out["LocArn"] == loc, f"GetAtt LocationArn {out['LocArn']!r} differs from Ref {loc!r}"

    seen = ds.describe_location_fsx_ontap(LocationArn=loc)
    got = {
        "arn": seen["LocationArn"],
        "uri": seen["LocationUri"],
        "svm": seen["StorageVirtualMachineArn"],
        "fs": seen["FsxFilesystemArn"],
        "groups": seen["SecurityGroupArns"],
        "nfs": seen["Protocol"]["NFS"]["MountOptions"]["Version"],
    }
    want = {
        "arn": loc,
        "uri": out["LocUri"],
        "svm": out["SvmArn"],
        "fs": out["FileSystemArn"],
        "groups": [sg_arn],
        "nfs": "NFS3",
    }
    assert got == want, f"DescribeLocationFsxOntap gives {got!r}, template implies {want!r}"
    assert out["LocFsArn"] == out["FileSystemArn"], (
        f"GetAtt FsxFilesystemArn {out['LocFsArn']!r}, file system {out['FileSystemArn']!r}"
    )
    tag_rows = _own_tags(ds, loc)
    assert tag_rows == [("sim2real", stack), ("sim2real-ontap-loc", label)], (
        f"location tags {tag_rows!r}"
    )

    # The one broken thing: an SVM id the stack's own file system never minted.
    absent_svm = (f"arn:{partition}:fsx:{ctx.region}:{ctx.account}:storage-virtual-machine/"
                  f"{out['FileSystemId']}/{_ABSENT_SVM_ID}")
    bad_name = ctx.unique_name("sim2real-cfnontaploc-bad-")
    bad_id = create_stack(ctx, cf, bad_name, _lone_location_template(absent_svm, sg_arn, label))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"unknown-SVM stack ended {status!r}"
    early = validation_rows(cf, bad_id)
    assert early == [], f"refused before the handler ran: {early!r}"
    reason = failed_reason(stack_events(cf, bad_id), "OntapLocation")
    # The run's file-system id is masked: the fixed wording and the fixed SVM id stay exact.
    refusal = handler_reason(reason, ctx.account, out["FileSystemId"])
    want_refusal = _unknown_svm_refusal(masked(absent_svm, ctx.account, out["FileSystemId"]))
    assert refusal == want_refusal, f"handler reason {refusal!r}, expected {want_refusal!r}"
    # Every location of the control's URI scheme is read; none names the refused SVM.
    scheme = urlsplit(out["LocUri"]).scheme
    same_kind = [r["LocationArn"] for r in paginate(ds, "list_locations", "Locations")
                 if urlsplit(r["LocationUri"]).scheme == scheme]
    assert loc in same_kind, f"control location {loc!r} not among {scheme!r} locations"
    stray = [a for a in same_kind
             if ds.describe_location_fsx_ontap(LocationArn=a)["StorageVirtualMachineArn"]
             == absent_svm]
    assert stray == [], f"a location naming the absent SVM exists: {stray!r}"

    # Deleting the control stack removes the location from DataSync's own read.
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, _STACK_DELETE_S)
    assert status == "DELETE_COMPLETE", (
        f"control stack delete ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    # The run's location ARN is masked; the code and the rest of the message stay exact.
    try:
        gone = ds.describe_location_fsx_ontap(LocationArn=loc)
    except ClientError as exc:
        err = exc.response["Error"]
        text = masked(err.get("Message") or "", ctx.account, masked(loc, ctx.account))
        got = (err.get("Code"), text)
        assert got == ("InvalidRequestException", "Location <name> is not found."), (
            f"read after delete raised {got!r}"
        )
    else:
        raise AssertionError(f"the deleted location still reads: {gone!r}")
    remaining = until(lambda: _locations_by_uri(ds, out["LocUri"]), lambda r: r == [])
    assert remaining == [], "the deleted location still lists"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
