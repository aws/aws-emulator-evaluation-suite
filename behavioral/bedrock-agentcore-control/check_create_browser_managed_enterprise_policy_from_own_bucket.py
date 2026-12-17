"""create-browser-managed-enterprise-policy-from-own-bucket."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-browser-managed-enterprise-policy-from-own-bucket"
GROUP = "configuration"
SERVICES = ["bedrock-agentcore-control"]

_POLICY_KEY = "chromium/managed/lockdown.json"
_POLICY = {"PasswordManagerEnabled": False, "AutofillAddressEnabled": False}


def _gone_ok(undo, *gone):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_undo


def _bucket(ctx):
    """A private bucket in the browser's Region holding one managed policy file."""
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-brpol-").lower()[:63]
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(
        Bucket=name, Key=_POLICY_KEY, Body=json.dumps(_POLICY).encode(), ContentType="application/json"
    )
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_object(Bucket=name, Key=_POLICY_KEY), "NoSuchBucket"))
    return name


def _remove_browser(ac, browser_id):
    """Delete the browser once it leaves CREATING, then wait until it reads not-found."""
    deadline = time.monotonic() + 300
    sent = False
    while True:
        try:
            status = ac.get_browser(browserId=browser_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if not sent and status not in ("CREATING", "DELETING"):
            ac.delete_browser(browserId=browser_id)
            sent = True
        if time.monotonic() > deadline:
            raise AssertionError(f"browser still present ({status}) after teardown budget")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateBrowser accepts a MANAGED enterprise policy file in the caller's own bucket: the
    browser reaches READY and GetBrowser returns the policy's type and S3 bucket and prefix.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-enterprise-policies.html
    """
    ac = ctx.client("bedrock-agentcore-control")
    bucket = _bucket(ctx)
    name = "".join(ch if ch.isalnum() else "_" for ch in ctx.unique_name("sim2real_brpol_"))[:48]

    policy = {"type": "MANAGED", "location": {"s3": {"bucket": bucket, "prefix": _POLICY_KEY}}}
    created = ac.create_browser(
        name=name,
        networkConfiguration={"networkMode": "PUBLIC"},
        enterprisePolicies=[policy],
        tags={"sim2real": CHECK},
    )
    browser_id = created["browserId"]
    ctx.on_cleanup(lambda bid=browser_id: _remove_browser(ac, bid))
    assert created["status"] in ("CREATING", "READY"), f"CreateBrowser answered status {created['status']!r}"

    deadline = time.monotonic() + 300
    while True:
        got = ac.get_browser(browserId=browser_id)
        if got["status"] != "CREATING" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got["status"] == "READY", f"browser settled in {got['status']!r}, expected READY"
    assert got["name"] == name, f"GetBrowser returned name {got['name']!r}"
    stored = got.get("enterprisePolicies")
    assert isinstance(stored, list) and len(stored) == 1, f"GetBrowser returned enterprisePolicies {stored!r}"
    assert stored[0]["type"] == "MANAGED", f"stored policy type was {stored[0].get('type')!r}"
    s3_loc = stored[0]["location"]["s3"]
    assert (s3_loc["bucket"], s3_loc["prefix"]) == (bucket, _POLICY_KEY), (
        f"stored policy location was {s3_loc!r}, expected the bucket and prefix passed"
    )

    listed = set()
    for page in ac.get_paginator("list_browsers").paginate(type="CUSTOM"):
        listed.update(b["browserId"] for b in page.get("browserSummaries", []))
    assert browser_id in listed, "the READY browser is missing from ListBrowsers(type=CUSTOM)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
