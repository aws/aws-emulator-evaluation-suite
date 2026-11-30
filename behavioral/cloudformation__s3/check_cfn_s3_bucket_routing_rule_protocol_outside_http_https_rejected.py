"""cfn-s3-bucket-routing-rule-protocol-outside-http-https-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-s3-bucket-routing-rule-protocol-outside-http-https-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
_PATH = "/Resources/Site/Properties/WebsiteConfiguration/RoutingRules/0/RedirectRule/Protocol"


def _site(bucket: str, protocol: str) -> str:
    rule = {"RoutingRuleCondition": {"KeyPrefixEquals": "docs/"},
            "RedirectRule": {"HostName": "www.example.com", "Protocol": protocol}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Site": {"Type": "AWS::S3::Bucket", "Properties": {
            "BucketName": bucket,
            "WebsiteConfiguration": {"IndexDocument": "index.html", "RoutingRules": [rule]},
            "Tags": _MARK,
        }}},
    })


def _until(read, done, what: str, budget_s: float = 300.0):
    """Call ``read`` until ``done(value)``; a timeout raises naming ``what``."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not settle in {budget_s}s; last {value!r}")
        time.sleep(2)


def _kill_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"call succeeded where a refusal was expected: {out!r}")


def _validation_rows(cfn, cs_id: str) -> list:
    rows, kw = [], {"ChangeSetName": cs_id}
    while True:
        page = cfn.describe_events(**kw)
        rows += [(e.get("LogicalResourceId"), e.get("ValidationStatus"),
                  e.get("ValidationStatusReason"), e.get("ValidationPath"))
                 for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"]
        if not page.get("NextToken"):
            return rows
        kw["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A website routing rule whose redirect Protocol is outside http/https fails change-set
    validation at that property and creates no bucket, while https deploys and reads back.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")

    good = ctx.unique_name("sim2real-xsvc-rr-ok-")
    ok_id = cfn.create_stack(StackName=ctx.unique_name("sim2real-xsvc-rr-ok-"),
                             TemplateBody=_site(good, "https"), Tags=_MARK)["StackId"]
    ctx.on_cleanup(lambda: _kill_stack(cfn, ok_id))
    status = _until(lambda: cfn.describe_stacks(StackName=ok_id)["Stacks"][0]["StackStatus"],
                    lambda s: not s.endswith("IN_PROGRESS"), "control stack")
    assert status == "CREATE_COMPLETE", f"https rule: stack ended {status!r}"
    rules = s3.get_bucket_website(Bucket=good)["RoutingRules"]
    assert [r["Redirect"].get("Protocol") for r in rules] == ["https"], (
        f"https rule read back as {rules!r}"
    )

    bad = ctx.unique_name("sim2real-xsvc-rr-bad-")
    made = cfn.create_change_set(StackName=ctx.unique_name("sim2real-xsvc-rr-bad-"),
                                 ChangeSetName=ctx.unique_name("sim2real-xsvc-rr-cs-"),
                                 ChangeSetType="CREATE", TemplateBody=_site(bad, "ftp"),
                                 Tags=_MARK)
    bad_id = made["StackId"]
    ctx.on_cleanup(lambda: _kill_stack(cfn, bad_id))
    cs = _until(lambda: cfn.describe_change_set(ChangeSetName=made["Id"]),
                lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"), "change set")
    assert (cs["Status"], cs["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"ftp rule: change set {(cs['Status'], cs['ExecutionStatus'])!r}, expected FAILED"
    )
    rows = _validation_rows(cfn, made["Id"])
    want = [("Site", "FAILED", "ftp is not a valid enum value. Supported values: [http, https]",
             _PATH)]
    assert rows == want, f"ftp rule: validation events {rows!r}, expected {want!r}"
    status = cfn.describe_stacks(StackName=bad_id)["Stacks"][0]["StackStatus"]
    assert status == "REVIEW_IN_PROGRESS", f"refused stack moved to {status!r}"
    got = _refusal(lambda: s3.head_bucket(Bucket=bad))
    assert got == ("404", "Not Found"), f"refused template's bucket answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
