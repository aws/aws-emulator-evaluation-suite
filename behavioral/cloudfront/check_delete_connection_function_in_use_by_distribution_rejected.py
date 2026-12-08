"""delete-connection-function-in-use-by-distribution-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-connection-function-in-use-by-distribution-rejected"
GROUP = "error-semantics"
SERVICES = ["cloudfront"]

_HANDLER = (
    b"function connectionHandler(connection) {\n"
    b"    var permitted = true;\n"
    b"    if (permitted) { connection.allow(); }\n"
    b"}\n"
)
_IN_USE_MESSAGE = (
    "The specified connection function is currently associated with a distribution. "
    "You must disassociate the connection function before you can delete it."
)


def _refusal(fn) -> tuple[int, str, str]:
    """(HTTP status, code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _managed_policy_id(cf, name: str) -> str:
    """The id of the AWS managed cache policy called ``name``, read from ListCachePolicies."""
    marker = None
    while True:
        kwargs = {"Type": "managed", "MaxItems": "100"}
        if marker:
            kwargs["Marker"] = marker
        page = cf.list_cache_policies(**kwargs)["CachePolicyList"]
        for item in page.get("Items", []):
            if item["CachePolicy"]["CachePolicyConfig"]["Name"] == name:
                return item["CachePolicy"]["Id"]
        marker = page.get("NextMarker")
        if not marker:
            raise AssertionError(f"no managed cache policy is named {name!r}")


def _wait_budget(ctx, floor_s: float = 30.0) -> float:
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 900.0) - 20.0)


def _deployed_etag(cf, dist_id: str, budget_s: float) -> str:
    """Poll the distribution until it reads Deployed and return its current ETag."""
    deadline = time.monotonic() + budget_s
    while True:
        got = cf.get_distribution(Id=dist_id)
        status = got["Distribution"]["Status"]
        if status == "Deployed":
            return got["ETag"]
        if time.monotonic() > deadline:
            raise AssertionError(f"distribution still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_distribution(ctx, cf, dist_id: str) -> None:
    try:
        etag = _deployed_etag(cf, dist_id, _wait_budget(ctx, 20.0))
        cf.delete_distribution(Id=dist_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchDistribution":
            raise


def _remove_function(cf, fn_id: str) -> None:
    """Cleanup delete of the function, waiting out a distribution that is still releasing it."""
    delay = 2.0
    for attempt in range(8):
        try:
            etag = cf.describe_connection_function(Identifier=fn_id)["ETag"]
            cf.delete_connection_function(Id=fn_id, IfMatch=etag)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "EntityNotFound":
                return
            if code != "CannotDeleteEntityWhileInUse" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A connection function a distribution references cannot be deleted (409), stays readable,
    and the same delete succeeds once that distribution is gone.
    """
    cf = ctx.client("cloudfront")
    fn_name = ctx.unique_name("sim2real-behav-cfn-inuse-").replace("_", "-")[:64]
    created = cf.create_connection_function(
        Name=fn_name,
        ConnectionFunctionConfig={"Comment": "in-use delete refusal", "Runtime": "cloudfront-js-2.0"},
        ConnectionFunctionCode=_HANDLER,
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )
    fn_id = created["ConnectionFunctionSummary"]["Id"]
    ctx.on_cleanup(lambda fid=fn_id: _remove_function(cf, fid))
    assert re.fullmatch(r"cf_[A-Za-z0-9]+", fn_id), f"connection function id has shape {fn_id!r}"
    cf.publish_connection_function(Id=fn_id, IfMatch=created["ETag"])
    fn_etag = cf.describe_connection_function(Identifier=fn_id)["ETag"]

    ref = ctx.unique_name("sim2real-behav-cfn-dist-")
    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": {
            "CallerReference": ref,
            "Comment": "references a connection function",
            "Enabled": False,
            "Origins": {"Quantity": 1, "Items": [{
                "Id": "edge-origin",
                "DomainName": f"{ref}.example.com",
                "CustomOriginConfig": {
                    "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
                },
            }]},
            "DefaultCacheBehavior": {
                "TargetOriginId": "edge-origin",
                "ViewerProtocolPolicy": "https-only",
                "CachePolicyId": _managed_policy_id(cf, "Managed-CachingDisabled"),
            },
            "ConnectionFunctionAssociation": {"Id": fn_id},
            "ViewerMtlsConfig": {"Mode": "passthrough"},
        },
        "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
    })["Distribution"]
    dist_id = dist["Id"]
    ctx.on_cleanup(lambda did=dist_id: _remove_distribution(ctx, cf, did))
    assert re.fullmatch(r"E[A-Z0-9]{8,}", dist_id), f"distribution id has shape {dist_id!r}"
    wired = dist["DistributionConfig"]["ConnectionFunctionAssociation"]["Id"]
    assert wired == fn_id, f"distribution references connection function {wired!r}, not its own"

    status, code, message = _refusal(lambda: cf.delete_connection_function(Id=fn_id, IfMatch=fn_etag))
    assert (status, code) == (409, "CannotDeleteEntityWhileInUse"), (
        f"deleting a referenced connection function answered {status} {code!r}: {message!r}"
    )
    assert message == _IN_USE_MESSAGE, f"in-use refusal message was {message!r}"

    still = cf.describe_connection_function(Identifier=fn_id)
    assert still["ConnectionFunctionSummary"]["Name"] == fn_name, (
        f"after the refused delete the function reads as {still['ConnectionFunctionSummary']!r}"
    )
    assert still["ETag"] == fn_etag, "the refused delete changed the function's version"

    cf.delete_distribution(Id=dist_id, IfMatch=_deployed_etag(cf, dist_id, _wait_budget(ctx)))
    gone = _refusal(lambda: cf.get_distribution(Id=dist_id))
    assert gone[:2] == (404, "NoSuchDistribution"), f"deleted distribution still reads: {gone!r}"

    released_etag = cf.describe_connection_function(Identifier=fn_id)["ETag"]
    deleted = cf.delete_connection_function(Id=fn_id, IfMatch=released_etag)
    deleted_status = deleted["ResponseMetadata"]["HTTPStatusCode"]
    assert deleted_status == 204, f"deleting the released connection function answered {deleted_status}"
    status, code, message = _refusal(lambda: cf.describe_connection_function(Identifier=fn_id))
    assert (status, code, message) == (404, "EntityNotFound", "The specified connection function does not exist."), (
        f"reading the deleted connection function answered {status} {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
