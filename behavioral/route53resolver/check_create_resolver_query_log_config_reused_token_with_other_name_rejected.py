"""create-resolver-query-log-config-reused-token-with-other-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resolver-query-log-config-reused-token-with-other-name-rejected"
GROUP = "query-log-config"
SERVICES = ["route53resolver"]

_LABEL = [{"Key": "sim2real", "Value": "qlc-token-other-name"}]


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` draws; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _remove_bucket(s3, bucket: str) -> None:
    """Empty, then delete, the destination bucket; a late delivery object is retried past."""
    for attempt in range(6):
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2 ** attempt)


def _remove_config(r53r, config_id: str, budget_s: float = 120.0) -> None:
    """Delete one configuration, then wait for its reads to answer not-found."""
    try:
        r53r.delete_resolver_query_log_config(ResolverQueryLogConfigId=config_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            r53r.get_resolver_query_log_config(ResolverQueryLogConfigId=config_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"the configuration was still readable {budget_s} s after delete")
        time.sleep(2)


def _ids_named(r53r, name: str) -> list[str]:
    """Ids of the configurations called ``name``, read across every page."""
    ids: list[str] = []
    for page in r53r.get_paginator("list_resolver_query_log_configs").paginate(
        Filters=[{"Name": "Name", "Values": [name]}]
    ):
        ids.extend(c["Id"] for c in page["ResolverQueryLogConfigs"])
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreatorRequestId already spent on one query logging configuration is refused with
    ResourceExistsException when resent with another Name, and nothing is created under that Name.
    """
    r53r = ctx.client("route53resolver")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-qlctok-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda b=bucket: _remove_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _LABEL})
    destination = f"arn:aws:s3:::{bucket}"

    token = ctx.unique_name("sim2real-qlctok-req-")
    first_name = ctx.unique_name("sim2real-qlctok-a-")
    made = r53r.create_resolver_query_log_config(
        Name=first_name, DestinationArn=destination, CreatorRequestId=token, Tags=_LABEL
    )["ResolverQueryLogConfig"]
    made_id = made["Id"]
    ctx.on_cleanup(lambda c=made_id: _remove_config(r53r, c))
    assert re.fullmatch(r"rqlc-[0-9a-f]+", made_id), f"the create minted an id shaped {made_id[:6]!r}..."

    other_name = ctx.unique_name("sim2real-qlctok-b-")
    stray: dict = {}

    def resend():
        out = r53r.create_resolver_query_log_config(
            Name=other_name, DestinationArn=destination, CreatorRequestId=token, Tags=_LABEL
        )
        stray["id"] = out["ResolverQueryLogConfig"]["Id"]
        return out

    try:
        got = _refused(resend)
    finally:
        if stray.get("id") and stray["id"] != made_id:
            ctx.on_cleanup(lambda c=stray["id"]: _remove_config(r53r, c))
    code, message = got
    # The message closes with a per-request trace id that no API returns, so it is cut off first.
    body, _, trace = message.partition(' Trace Id: "')
    expected = (
        "ResourceExistsException",
        f"[RSLVR-01101] The query logging configuration '{made_id}' with the CreatorRequestId "
        f"'{token}' already exists.",
    )
    assert (code, body) == expected, (
        f"reusing the token under another Name drew {(code, message)!r}, expected {expected!r}"
    )
    assert re.fullmatch(r'[0-9A-Za-z-]+"', trace), f"the refusal's trace id suffix reads {trace!r}"

    kept = r53r.get_resolver_query_log_config(ResolverQueryLogConfigId=made_id)["ResolverQueryLogConfig"]
    assert kept["Name"] == first_name, (
        f"the refused resend renamed the first configuration to {kept['Name']!r}, expected {first_name!r}"
    )
    assert _ids_named(r53r, other_name) == [], "a configuration under the refused Name was created anyway"

    control = r53r.create_resolver_query_log_config(
        Name=other_name,
        DestinationArn=destination,
        CreatorRequestId=ctx.unique_name("sim2real-qlctok-ctl-"),
        Tags=_LABEL,
    )["ResolverQueryLogConfig"]
    control_id = control["Id"]
    ctx.on_cleanup(lambda c=control_id: _remove_config(r53r, c))
    assert control_id != made_id, "the control create with a fresh token answered the first configuration"
    deadline = time.monotonic() + 60
    while True:
        listed = _ids_named(r53r, other_name)
        if listed == [control_id] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == [control_id], (
        f"under the second Name the listing holds {len(listed)} configuration(s); expected the control"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
