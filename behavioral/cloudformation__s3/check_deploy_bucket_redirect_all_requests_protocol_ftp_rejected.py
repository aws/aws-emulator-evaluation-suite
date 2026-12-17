"""deploy-bucket-redirect-all-requests-protocol-ftp-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-bucket-redirect-all-requests-protocol-ftp-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_RESTING = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _resting_status(cfn, stack_id: str, budget_s: float = 420.0) -> str:
    """Wait for the stack to stop changing and return its status."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _RESTING:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(5)


def _remove_stack(cfn, stack_id: str):
    def undo() -> None:
        cfn.delete_stack(StackName=stack_id)
        status = _resting_status(cfn, stack_id)
        if status != "DELETE_COMPLETE":
            raise AssertionError(f"stack removal ended {status!r}")

    return undo


def _redirect_stack(bucket: str, protocol: str) -> str:
    return json.dumps({
        "Resources": {"Redirector": {"Type": "AWS::S3::Bucket", "Properties": {
            "BucketName": bucket,
            "Tags": [{"Key": "sim2real", "Value": bucket}],
            "WebsiteConfiguration": {
                "RedirectAllRequestsTo": {"HostName": "example.com", "Protocol": protocol}
            },
        }}},
        "Outputs": {"Site": {"Value": {"Fn::GetAtt": ["Redirector", "WebsiteURL"]}}},
    })


def _error_of(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got {got!r}")


class _NoFollow(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _ssl_context(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes",
      "concern:data-plane", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """RedirectAllRequestsTo.Protocol on an AWS::S3::Bucket accepts only http or https: ftp fails
    without creating the bucket, while https deploys a website that redirects every request."""
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-redir-")

    refused = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-redir-ftp-"),
        TemplateBody=_redirect_stack(bucket, "ftp"),
        Tags=[{"Key": "sim2real", "Value": bucket}],
    )["StackId"]
    ctx.on_cleanup(_remove_stack(cfn, refused))
    status = _resting_status(cfn, refused)
    assert status == "ROLLBACK_COMPLETE", f"Protocol ftp left the stack {status!r}"
    events = cfn.describe_stack_events(StackName=refused)["StackEvents"]
    made = [e["ResourceStatus"] for e in events
            if e["LogicalResourceId"] == "Redirector" and e["ResourceStatus"] == "CREATE_COMPLETE"]
    assert made == [], f"the bucket resource reported {made!r} under Protocol ftp"
    got = _error_of(lambda: s3.head_bucket(Bucket=bucket))
    assert got == ("404", "Not Found"), f"HeadBucket after the refused stack answered {got!r}"

    accepted = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-redir-https-"),
        TemplateBody=_redirect_stack(bucket, "https"),
        Tags=[{"Key": "sim2real", "Value": bucket}],
    )["StackId"]
    ctx.on_cleanup(_remove_stack(cfn, accepted))
    status = _resting_status(cfn, accepted)
    assert status == "CREATE_COMPLETE", f"Protocol https left the stack {status!r}"
    redirect = s3.get_bucket_website(Bucket=bucket).get("RedirectAllRequestsTo")
    assert redirect == {"HostName": "example.com", "Protocol": "https"}, (
        f"GetBucketWebsite RedirectAllRequestsTo was {redirect!r}"
    )

    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=accepted)["Stacks"][0].get("Outputs", [])}
    assert "Site" in outputs, f"stack outputs were {sorted(outputs)!r}"
    url = ctx.s3_website_urls([outputs["Site"]], bucket)[0].rstrip("/") + "/any/page.html"
    target_url, route_headers = ctx.endpoint_route(url)
    opener = urllib.request.build_opener(
        _NoFollow, urllib.request.HTTPSHandler(context=_ssl_context(ctx.http_verify)))
    deadline = time.monotonic() + 120
    while True:
        try:
            req = urllib.request.Request(target_url, method="GET", headers=route_headers)
            resp = opener.open(req, timeout=15)
            code, location = resp.status, resp.headers.get("Location")
        except urllib.error.HTTPError as exc:
            code, location = exc.code, exc.headers.get("Location")
        # A new website configuration can take a moment to reach the website endpoint.
        if code == 301 or code >= 500 or time.monotonic() > deadline:
            break
        time.sleep(5)
    assert (code, location) == (301, "https://example.com/any/page.html"), (
        f"the website endpoint answered {code!r} with Location {location!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
