"""nodejs-function-sdk-v3-describe-of-deleted-security-group-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs-function-sdk-v3-describe-of-deleted-security-group-rejected"
GROUP = "data-plane"
SERVICES = ["ec2", "lambda"]

_RUNTIME = "nodejs22.x"
_VPC_CIDR = "10.84.0.0/16"
_BASIC_EXEC = "arn:{partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

# The runtime ships the AWS SDK for JavaScript v3; the CommonJS handler requires it, bundling nothing.
_HANDLER = """\
const { EC2Client, DescribeSecurityGroupsCommand } = require('@aws-sdk/client-ec2');

exports.handler = async (event) => {
  const ec2 = new EC2Client({});
  const out = {};
  for (const id of event.groupIds) {
    try {
      const r = await ec2.send(new DescribeSecurityGroupsCommand({ GroupIds: [id] }));
      out[id] = { groups: r.SecurityGroups.map((g) => [g.GroupId, g.GroupName, g.VpcId]) };
    } catch (e) {
      out[id] = { error: e.name, code: e.Code || e.name, message: e.message,
                  status: e.$metadata ? e.$metadata.httpStatusCode : null };
    }
  }
  return out;
};
"""


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A nodejs22.x function's bundled SDK v3 DescribeSecurityGroups of a group the check deleted
    throws InvalidGroup.NotFound with EC2's message, while the live sibling group is described.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-nodejs.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-xsvc-sdkec2n-")

    def tag_specs(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": [
            {"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": marker}]}]

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR,
                            TagSpecifications=tag_specs("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    live = ec2.create_security_group(
        GroupName=marker + "-live", Description="sim2real live group", VpcId=vpc_id,
        TagSpecifications=tag_specs("security-group"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=live: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    gone = ec2.create_security_group(
        GroupName=marker + "-gone", Description="sim2real deleted group", VpcId=vpc_id,
        TagSpecifications=tag_specs("security-group"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=gone: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    ec2.delete_security_group(GroupId=gone)
    _wait_group_gone(ec2, gone)

    role_arn = _execution_role(ctx, [{
        "Effect": "Allow", "Action": "ec2:DescribeSecurityGroups", "Resource": "*"}])
    fn = _function(ctx, role_arn)

    out = _invoke_with_iam_retry(ctx, fn, {"groupIds": [live, gone]})
    assert out.get(live) == {"groups": [[live, marker + "-live", vpc_id]]}, (
        f"positive control: the function's describe of the live group answered {out.get(live)!r}")
    refused = out.get(gone, {})
    assert refused.get("error") == "InvalidGroup.NotFound", (
        f"the function's describe of the deleted group answered {refused!r}, "
        "expected InvalidGroup.NotFound")
    want = f"The security group '{gone}' does not exist"
    assert refused.get("message") == want, (
        f"InvalidGroup.NotFound message {refused.get('message')!r}, expected {want!r}")
    assert refused.get("status") == 400, f"the refusal's HTTP status was {refused.get('status')!r}"


def _wait_group_gone(ec2, group_id: str) -> None:
    """Poll until EC2 itself answers InvalidGroup.NotFound for ``group_id``."""
    deadline = time.monotonic() + 120
    while True:
        try:
            ec2.describe_security_groups(GroupIds=[group_id])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidGroup.NotFound":
                return
            raise
        assert time.monotonic() < deadline, "deleted group still described after 120s"
        time.sleep(2)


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
    name = ctx.unique_name("sim2real-xsvc-sdkec2n-role-")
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
    name = ctx.unique_name("sim2real-xsvc-sdkec2n-fn-")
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
        if not any(v.get("error") == "UnauthorizedOperation" for v in out.values()):
            return out
        time.sleep(min(2 ** attempt, 10))
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
