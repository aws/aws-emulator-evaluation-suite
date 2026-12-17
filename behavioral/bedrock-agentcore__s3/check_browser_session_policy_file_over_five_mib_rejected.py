"""browser-session-policy-file-over-five-mib-rejected."""
from __future__ import annotations

import time
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-session-policy-file-over-five-mib-rejected"
GROUP = "enterprise-policy"
SERVICES = ["bedrock-agentcore", "s3"]

_BROWSER = "aws.browser.v1"  # the AWS-managed default browser; no Browser resource is created
_LIMIT_BYTES = 5 * 1024 * 1024  # "Each policy file ... cannot exceed 5 MB in size."
_DOC = b'{"BookmarkBarEnabled": true}'


def _error(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _padded(size: int) -> bytes:
    """A valid JSON policy document of exactly ``size`` bytes: trailing whitespace is legal JSON."""
    return _DOC + b" " * (size - len(_DOC))


def _make_bucket(ctx, s3) -> str:
    """A fresh bucket in the check's Region whose teardown empties it, then deletes it."""
    bucket = ctx.unique_name("sim2real-agc-size-")[:63].lower()
    params = {"Bucket": bucket}
    # us-east-1 is the one Region CreateBucket takes without a LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def _drop() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                for item in page.get("Contents", []):
                    s3.delete_object(Bucket=bucket, Key=item["Key"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop)
    return bucket


def _end_session(bac, session_id: str) -> None:
    """Stop the session unless it already terminated; a session that is gone counts as stopped."""
    try:
        status = bac.get_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)["status"]
        if status != "TERMINATED":
            bac.stop_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise



def _listed_names(bac) -> set[str]:
    """Names of the default browser's sessions of any status, across every page of the list."""
    names: set[str] = set()
    kwargs = {"browserIdentifier": _BROWSER, "maxResults": 100}
    for _ in range(20):
        page = bac.list_browser_sessions(**kwargs)
        names.update(item.get("name", "") for item in page["items"])
        if not page.get("nextToken"):
            return names
        kwargs["nextToken"] = page["nextToken"]
    raise AssertionError("ListBrowserSessions still returned a nextToken after 20 pages")


def _listed_without(bac, started: str, refused: str) -> None:
    """Read the session list until the started session shows in it, then require the refused
    request's name to be missing from that same read."""
    deadline = time.monotonic() + 60
    while True:
        names = _listed_names(bac)
        if started in names:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"started session {started!r} was not listed within 60 s")
        time.sleep(2)
    assert refused not in names, f"the refused request left a session named {refused!r} listed"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartBrowserSession sizes each enterprise policy object in S3: a file of exactly 5 MiB starts
    a session, and one byte more is refused with a message quoting the object's size and starts
    no session.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-enterprise-policies.html
    """
    s3 = ctx.client("s3")
    bac = ctx.client("bedrock-agentcore")
    bucket = _make_bucket(ctx, s3)

    at_key = "policies/at-limit/recommended.json"
    over_key = "policies/over-limit/recommended.json"
    s3.put_object(Bucket=bucket, Key=at_key, Body=_padded(_LIMIT_BYTES), ContentType="application/json")
    s3.put_object(Bucket=bucket, Key=over_key, Body=_padded(_LIMIT_BYTES + 1),
                  ContentType="application/json")
    for key, size in ((at_key, _LIMIT_BYTES), (over_key, _LIMIT_BYTES + 1)):
        stored = s3.head_object(Bucket=bucket, Key=key)["ContentLength"]
        assert stored == size, f"S3 stores {key} as {stored} bytes, expected {size}"

    def _start(key: str, name: str):
        return bac.start_browser_session(
            browserIdentifier=_BROWSER,
            name=name,
            sessionTimeoutSeconds=300,
            enterprisePolicies=[
                {"type": "RECOMMENDED", "location": {"s3": {"bucket": bucket, "prefix": key}}}
            ],
        )

    # At the limit: accepted.
    at_name = ctx.unique_name("sim2real-agc-size-ok-")[:100]
    session_id = _start(at_key, at_name)["sessionId"]
    ctx.on_cleanup(lambda sid=session_id: _end_session(bac, sid))
    session = bac.get_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)
    assert session["status"] == "READY", f"at-limit session status was {session['status']!r}"
    assert session.get("enterprisePolicies") == [
        {"type": "RECOMMENDED", "location": {"s3": {"bucket": bucket, "prefix": at_key}}}
    ], f"at-limit session reported policies {session.get('enterprisePolicies')!r}"

    # One byte past it: refused, naming the object and its size.
    over_name = ctx.unique_name("sim2real-agc-size-no-")[:100]
    code, message = _error(lambda: _start(over_key, over_name))
    # The bucket and key this run wrote are masked, so they must appear exactly where named.
    got = (code, message.replace(bucket, "<bucket>").replace(over_key, "<key>"))
    assert got == (
        "ValidationException",
        f"Policy file size exceeds 5MB limit for bucket: <bucket>, key: <key>. "
        f"Current size: {_LIMIT_BYTES + 1:,} bytes",
    ), f"a {_LIMIT_BYTES + 1}-byte policy file was answered {(code, message)!r}"
    _listed_without(bac, at_name, over_name)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
