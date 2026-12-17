"""deploy-wait-condition-withholds-a-security-group-until-its-presigned-url-is-signaled."""
from __future__ import annotations

import calendar
import json
import re
import ssl
import time
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-wait-condition-withholds-a-security-group-until-its-presigned-url-is-signaled"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

_STACK_BUDGET_S = 600.0
_DONE = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
_SIGNAL_ID = "first-signal"
_SIGNAL_DATA = "configuration finished"


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _template(tag_value):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Net": {"Type": "AWS::EC2::VPC", "Properties": {
                "CidrBlock": "10.62.0.0/16",
                "Tags": [{"Key": "sim2real", "Value": tag_value}],
            }},
            "Handle": {"Type": "AWS::CloudFormation::WaitConditionHandle"},
            "Gate": {"Type": "AWS::CloudFormation::WaitCondition", "Properties": {
                "Handle": {"Ref": "Handle"}, "Timeout": "300", "Count": 1,
            }},
            "Gated": {"Type": "AWS::EC2::SecurityGroup", "DependsOn": "Gate", "Properties": {
                "GroupDescription": "created only after the wait condition is signaled",
                "VpcId": {"Ref": "Net"},
                "Tags": [{"Key": "sim2real", "Value": tag_value}],
            }},
        },
        "Outputs": {
            "Signals": {"Value": {"Fn::GetAtt": ["Gate", "Data"]}},
            "GatedId": {"Value": {"Fn::GetAtt": ["Gated", "GroupId"]}},
        },
    })


def _stack_status(cf, stack_id):
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _await_stack(cf, stack_id, budget_s):
    """Poll the stack until it leaves every *_IN_PROGRESS state; return that status."""
    deadline = time.monotonic() + budget_s
    while True:
        status = _stack_status(cf, stack_id)
        if status in _DONE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cf, stack_id):
    """Delete the stack, also one still waiting on its handle, and raise unless DELETE_COMPLETE."""
    if _stack_status(cf, stack_id) == "DELETE_COMPLETE":
        return
    cf.delete_stack(StackName=stack_id)
    status = _await_stack(cf, stack_id, _STACK_BUDGET_S)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _created(cf, stack_id, logical_id, budget_s=300.0):
    """The physical id of ``logical_id`` once its own status is CREATE_COMPLETE."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            row = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical_id)
            detail = row["StackResourceDetail"]
            if detail["ResourceStatus"] == "CREATE_COMPLETE":
                return detail["PhysicalResourceId"]
        except ClientError as exc:
            # The resource row appears only once CloudFormation starts on it.
            if exc.response["Error"]["Code"] != "ValidationError":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{logical_id} not CREATE_COMPLETE after {budget_s:.0f}s")
        time.sleep(2)


def _group_names(ec2, vpc_id):
    rows = []
    kw = {"Filters": [{"Name": "vpc-id", "Values": [vpc_id]}]}
    while True:
        page = ec2.describe_security_groups(**kw)
        rows.extend(page["SecurityGroups"])
        if not page.get("NextToken"):
            return sorted(g["GroupName"] for g in rows)
        kw["NextToken"] = page["NextToken"]


def _expiry_epoch(query):
    """When a presigned URL lapses: SigV4 X-Amz-Date plus X-Amz-Expires, or SigV2 Expires."""
    if "X-Amz-Signature" in query:
        signed = calendar.timegm(time.strptime(query["X-Amz-Date"][0], "%Y%m%dT%H%M%SZ"))
        return signed + int(query["X-Amz-Expires"][0])
    return int(query["Expires"][0])


def _bucket_of(url):
    """The bucket of an S3 URL, virtual-hosted (bucket.s3...) or path-style (/bucket/key)."""
    parts = urllib.parse.urlsplit(url)
    label = parts.hostname.split(".")[0]
    path_style = label == "s3" or label.startswith("s3-") or label.isdigit() or label == "localhost"
    if not path_style:
        return label, urllib.parse.unquote(parts.path.lstrip("/"))
    bucket, _, key = parts.path.lstrip("/").partition("/")
    return bucket, urllib.parse.unquote(key)


@tags("axis:negative-delivery", "cap:c3", "concern:deploy", "concern:data-plane",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A wait condition holds back the EC2 group that depends on it until its handle URL is signaled.

    The handle is a presigned PUT into cloudformation-waitcondition-<region>; the signal's data
    comes back as the condition's Data and the group then exists in the stack's VPC.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-xsvc-waitcond-")

    created = {}

    def _cleanup():
        if "id" in created:
            _remove_stack(cf, created["id"])

    ctx.on_cleanup(_cleanup)
    created["id"] = cf.create_stack(StackName=name, TemplateBody=_template(name),
                                    Tags=[{"Key": "sim2real", "Value": name}])["StackId"]
    stack_id = created["id"]
    arn_shape = (rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}"
                 rf":stack/{re.escape(name)}/[0-9a-f-]+")
    assert re.fullmatch(arn_shape, stack_id), "StackId is not this stack's ARN"

    vpc_id = _created(cf, stack_id, "Net")
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), "the VPC physical id is not shaped vpc-<hex>"
    url = _created(cf, stack_id, "Handle")
    # A presigned URL carries its signature, credential scope and expiry in the query string.
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    sigv4 = ("X-Amz-Signature", "X-Amz-Credential", "X-Amz-Date", "X-Amz-Expires")
    sigv2 = ("Signature", "AWSAccessKeyId", "Expires")
    signed = {"sigv4": all(query.get(k, [""])[0] for k in sigv4),
              "sigv2": all(query.get(k, [""])[0] for k in sigv2)}
    assert any(signed.values()), f"handle URL carries no complete signature (by scheme): {signed!r}"
    assert _expiry_epoch(query) > time.time(), "handle URL signature has already expired"
    bucket, key = _bucket_of(url)
    assert bucket == f"cloudformation-waitcondition-{ctx.region}", (
        f"handle URL bucket {bucket!r}, expected cloudformation-waitcondition-{ctx.region}"
    )
    # The object key is the stack id, a per-handle token, then the handle's logical id.
    prefix, _, rest = key.partition(f"{stack_id}/")
    tail = rest.split("/")
    assert (prefix, len(tail), bool(tail[0]), tail[-1]) == ("", 2, True, "Handle"), (
        f"handle URL key holds {len(tail)} segment(s) after the stack id, a token of "
        f"{len(tail[0])} char(s), ending {tail[-1]!r}"
    )

    # The group depends on the unsignaled condition, so only the VPC's own default group exists.
    held = _group_names(ec2, vpc_id)
    assert held == ["default"], f"groups in the stack VPC before the signal: {held!r}"

    body = json.dumps({"Status": "SUCCESS", "Reason": "ready", "UniqueId": _SIGNAL_ID,
                       "Data": _SIGNAL_DATA}).encode()
    req = urllib.request.Request(ctx.endpoint_url(url), data=body, method="PUT",
                                 headers={"Content-Type": ""})
    with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
        assert resp.status == 200, f"signal PUT answered {resp.status!r}"

    status = _await_stack(cf, stack_id, _STACK_BUDGET_S)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r} after the signal"
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    signals = json.loads(outputs["Signals"])
    assert signals == {_SIGNAL_ID: _SIGNAL_DATA}, f"wait condition Data {signals!r}"

    group_id = outputs["GatedId"]
    assert re.fullmatch(r"sg-[0-9a-f]+", group_id), "the released group id is not shaped sg-<hex>"
    group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
    seen = (group["VpcId"] == vpc_id,
            {t["Key"]: t["Value"] for t in group.get("Tags", [])}.get(
                "aws:cloudformation:logical-id"))
    assert seen == (True, "Gated"), f"released group (in stack VPC, logical id): {seen!r}"
    after = _group_names(ec2, vpc_id)
    assert after == sorted(["default", group["GroupName"]]), f"groups after the signal {after!r}"

    _remove_stack(cf, stack_id)
    try:
        left = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"]
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        want = ("InvalidGroup.NotFound", f"The security group '{group_id}' does not exist")
        assert err == want, f"after the stack delete the group read {err!r}"
    else:
        raise AssertionError(f"group still listed after the stack delete: {left!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
