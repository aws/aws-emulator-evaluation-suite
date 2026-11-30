"""nodejs-function-sdk-v3-describes-its-own-vpc-and-security-group."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs-function-sdk-v3-describes-its-own-vpc-and-security-group"
GROUP = "data-plane"
SERVICES = ["ec2", "lambda"]

_RUNTIME = "nodejs22.x"
_VPC_CIDR = "10.83.0.0/16"
_BASIC_EXEC = "arn:{partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

# The runtime ships the AWS SDK for JavaScript v3; the CommonJS handler requires it, bundling nothing.
_HANDLER = """\
const { EC2Client, DescribeVpcsCommand, DescribeSecurityGroupsCommand } = require('@aws-sdk/client-ec2');

exports.handler = async (event) => {
  const ec2 = new EC2Client({});
  try {
    const vpcs = await ec2.send(new DescribeVpcsCommand({ VpcIds: [event.vpcId] }));
    const sgs = await ec2.send(new DescribeSecurityGroupsCommand({ GroupIds: [event.groupId] }));
    return {
      vpcs: vpcs.Vpcs.map((v) => ({
        VpcId: v.VpcId, CidrBlock: v.CidrBlock, OwnerId: v.OwnerId,
        Tags: (v.Tags || []).map((t) => [t.Key, t.Value]),
      })),
      groups: sgs.SecurityGroups.map((g) => ({
        GroupId: g.GroupId, GroupName: g.GroupName, Description: g.Description,
        VpcId: g.VpcId, OwnerId: g.OwnerId,
        Tags: (g.Tags || []).map((t) => [t.Key, t.Value]),
        Ingress: (g.IpPermissions || []).map((p) => ({
          IpProtocol: p.IpProtocol, FromPort: p.FromPort, ToPort: p.ToPort,
          Cidrs: (p.IpRanges || []).map((r) => r.CidrIp),
        })),
      })),
    };
  } catch (e) {
    return { error: e.name, message: e.message };
  }
};
"""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A nodejs22.x function calling DescribeVpcs and DescribeSecurityGroups through the runtime's
    bundled SDK v3 client-ec2 sees the check's own VPC and group exactly as EC2 reports them.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-nodejs.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-xsvc-sdkec2-")

    def tag_specs(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": [
            {"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": marker}]}]

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR,
                            TagSpecifications=tag_specs("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    group_id = ec2.create_security_group(
        GroupName=marker, Description="sim2real sdk v3 describe", VpcId=vpc_id,
        TagSpecifications=tag_specs("security-group"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=group_id: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 8443, "ToPort": 8443,
        "IpRanges": [{"CidrIp": "10.83.4.0/24"}]}])

    role_arn = _execution_role(ctx, [{
        "Effect": "Allow", "Action": ["ec2:DescribeVpcs", "ec2:DescribeSecurityGroups"],
        "Resource": "*"}])
    fn = _function(ctx, role_arn)

    out = _invoke_with_iam_retry(ctx, fn, {"vpcId": vpc_id, "groupId": group_id})
    assert "error" not in out, f"the function's EC2 call failed: {out!r}"

    want_vpc = _vpc_view(ec2, vpc_id)
    want_group = _group_view(ec2, group_id)
    assert want_vpc["CidrBlock"] == _VPC_CIDR and want_vpc["OwnerId"] == ctx.account, (
        f"EC2 itself reports the VPC as {want_vpc!r}")
    assert want_group["GroupName"] == marker and want_group["VpcId"] == vpc_id, (
        f"EC2 itself reports the group as {want_group!r}")
    assert want_group["Ingress"] == [{"IpProtocol": "tcp", "FromPort": 8443, "ToPort": 8443,
                                      "Cidrs": ["10.83.4.0/24"]}], (
        f"EC2 itself reports the group's ingress as {want_group['Ingress']!r}")

    got_vpcs = [_normalise(v) for v in out.get("vpcs", [])]
    got_groups = [_normalise(g) for g in out.get("groups", [])]
    assert got_vpcs == [want_vpc], (
        f"the function's DescribeVpcs saw {got_vpcs!r}, EC2 reports [{want_vpc!r}]")
    assert got_groups == [want_group], (
        f"the function's DescribeSecurityGroups saw {got_groups!r}, EC2 reports [{want_group!r}]")


def _normalise(view: dict) -> dict:
    """A view with its tag pairs as a sorted list, so tag order never decides equality."""
    out = dict(view)
    out["Tags"] = sorted([list(t) for t in view.get("Tags", [])])
    return out


def _vpc_view(ec2, vpc_id: str) -> dict:
    v = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]
    return _normalise({"VpcId": v["VpcId"], "CidrBlock": v["CidrBlock"], "OwnerId": v["OwnerId"],
                       "Tags": [[t["Key"], t["Value"]] for t in v.get("Tags", [])]})


def _group_view(ec2, group_id: str) -> dict:
    g = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    return _normalise({
        "GroupId": g["GroupId"], "GroupName": g["GroupName"], "Description": g["Description"],
        "VpcId": g["VpcId"], "OwnerId": g["OwnerId"],
        "Tags": [[t["Key"], t["Value"]] for t in g.get("Tags", [])],
        "Ingress": [{"IpProtocol": p["IpProtocol"], "FromPort": p.get("FromPort"),
                     "ToPort": p.get("ToPort"), "Cidrs": [r["CidrIp"] for r in p.get("IpRanges", [])]}
                    for p in g.get("IpPermissions", [])],
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads")
            time.sleep(interval_s)


def _execution_role(ctx, statements: list) -> str:
    """A role Lambda may assume, with basic execution plus exactly ``statements`` inline."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-sdkec2-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = _BASIC_EXEC.format(partition=arn.split(":")[1])
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                             "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="sim2real-inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="sim2real-inline"),
        "NoSuchEntity"))
    return arn


def _zip(code: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.js", code)
    return buf.getvalue()


def _function(ctx, role_arn: str) -> str:
    """The handler as a function, created through the role-propagation window and Active."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-xsvc-sdkec2-fn-")
    # Registered before the create, so LIFO runs it after the function's own delete.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime=_RUNTIME, Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=60, MemorySize=256,
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A fresh role is not assumable until IAM propagates; no API reports when it is.
            if "cannot be assumed" not in str(exc) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 180
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf.get("State") in ("Active", "Failed"):
            break
        assert time.monotonic() < deadline, f"function stayed {conf.get('State')!r} for 180s"
        time.sleep(1)
    assert conf["State"] == "Active", (
        f"function ended {conf['State']!r}: {conf.get('StateReason')!r}")
    return name


def _invoke_with_iam_retry(ctx, fn: str, event: dict) -> dict:
    """One invoke's payload, re-invoked while the inline grant is still propagating."""
    lam = ctx.client("lambda", config=Config(read_timeout=90, retries={"max_attempts": 0}))
    out: dict = {}
    for attempt in range(8):
        resp = lam.invoke(FunctionName=fn, InvocationType="RequestResponse",
                          Payload=json.dumps(event).encode())
        raw = resp["Payload"].read()
        out = json.loads(raw) if raw else {}
        assert resp.get("FunctionError") is None, (
            f"the function raised: {resp.get('FunctionError')!r} {out!r}")
        if out.get("error") != "UnauthorizedOperation":
            return out
        time.sleep(min(2 ** attempt, 10))
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
