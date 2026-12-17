"""create-browser-managed-policy-object-not-uploaded-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-browser-managed-policy-object-not-uploaded-rejected"
GROUP = "error-semantics"
SERVICES = ["bedrock-agentcore-control", "s3"]

_POLICY = {"PasswordManagerEnabled": False, "AutofillAddressEnabled": False}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBrowser with a MANAGED enterprise policy whose S3 object is not uploaded is refused
    and creates nothing; once the policy file exists the identical request yields a READY browser.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-enterprise-policies.html
    """
    control = ctx.client("bedrock-agentcore-control")
    s3 = ctx.client("s3")
    bucket = _bucket_name(ctx, "sim2real-xsvc-brpol-")
    _create_bucket(ctx, s3, bucket)
    key = "policies/managed.json"
    absent = _refusal(lambda: s3.head_object(Bucket=bucket, Key=key), "HeadObject")
    assert absent[0] == "404", f"the policy file must not exist yet; HeadObject said {absent!r}"

    name = _browser_name(ctx, "sim2realbrpol")
    policies = [{"type": "MANAGED", "location": {"s3": {"bucket": bucket, "prefix": key}}}]
    request = {
        "name": name,
        "networkConfiguration": {"networkMode": "PUBLIC"},
        "enterprisePolicies": policies,
        "tags": {"sim2real": CHECK},
    }
    try:
        made = control.create_browser(**request)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        bid = made["browserId"]
        ctx.on_cleanup(lambda: _delete_browser(control, bid))
        raise AssertionError(f"CreateBrowser accepted the absent policy file s3://{bucket}/{key}")
    # The message names the request's bucket; it is compared with that name as a placeholder.
    got = (got[0], got[1].replace(bucket, "<bucket>"))
    want = ("ValidationException", "S3 object not found - bucket: <bucket>, key: " + key)
    assert got == want, f"expected {want!r} for the absent policy file, got {got!r}"
    assert name not in _browser_names(control), (
        f"browser {name!r} is listed although its create was refused"
    )

    s3.put_object(Bucket=bucket, Key=key, Body=json.dumps(_POLICY).encode(),
                  ContentType="application/json")
    bid = control.create_browser(**request)["browserId"]
    ctx.on_cleanup(lambda: _delete_browser(control, bid))
    browser = _settle(control, bid)
    assert browser["status"] == "READY", (
        f"the identical browser settled at {browser['status']!r}: {browser.get('failureReason')!r}"
    )
    reported = browser["enterprisePolicies"]
    assert reported == policies, f"GetBrowser reports policies {reported!r}, expected {policies!r}"
    assert name in _browser_names(control), f"READY browser {name!r} is missing from the list"


def _refusal(call, what):
    """The (code, message) of a refused call; raises when the call succeeds."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"{what} succeeded; expected a refusal")


def _settle(control, bid):
    deadline = time.monotonic() + 240
    while True:
        browser = control.get_browser(browserId=bid)
        if browser["status"] not in ("CREATING", "UPDATING"):
            return browser
        if time.monotonic() > deadline:
            raise AssertionError(f"browser still {browser['status']!r} after 240s")
        time.sleep(2)


def _browser_names(control):
    names, token = set(), None
    while True:
        kwargs = {"type": "CUSTOM"}
        if token:
            kwargs["nextToken"] = token
        page = control.list_browsers(**kwargs)
        names.update(b["name"] for b in page["browserSummaries"])
        token = page.get("nextToken")
        if not token:
            return names


def _delete_browser(control, bid):
    """Delete the browser and read until the service reports it gone."""
    try:
        control.delete_browser(browserId=bid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 180
    while True:
        try:
            control.get_browser(browserId=bid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("browser still readable 180s after its delete")
        time.sleep(2)


def _browser_name(ctx, prefix):
    return "".join(c for c in ctx.unique_name(prefix) if c.isalnum())[:48]


def _bucket_name(ctx, prefix):
    raw = ctx.unique_name(prefix).lower()
    return "".join(c if c.isalnum() or c == "-" else "-" for c in raw)[:63].strip("-")


def _create_bucket(ctx, s3, bucket):
    # us-east-1 takes no LocationConstraint; every other Region needs one.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _drop_bucket(s3, bucket):
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
