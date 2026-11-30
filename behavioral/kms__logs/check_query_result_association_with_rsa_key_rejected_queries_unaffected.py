"""query-result-association-with-rsa-key-rejected-queries-unaffected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-result-association-with-rsa-key-rejected-queries-unaffected"
GROUP = "key-spec"
SERVICES = ["kms", "logs"]


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _poll(ctx, label, read, floor_s=20.0, cap_s=240.0):
    """First truthy ``read()``; raises when the wait, capped by the time left, is spent."""
    end = time.monotonic() + cap_s
    while True:
        seen = read()
        if seen:
            return seen
        left = ctx.time_left()
        if time.monotonic() > end or (left is not None and left < floor_s):
            raise AssertionError(f"no {label} within {cap_s:.0f}s")
        time.sleep(2)


def _denied(call, undo_if_accepted):
    """``(code, message)`` of the refusal; an acceptance is undone first, then fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    undo_if_accepted()
    raise AssertionError(f"the association was accepted, answering {reply!r}")


def _policy_for_logs(partition, account, region):
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Sid": "KeyAdministration", "Effect": "Allow",
         "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "LogsInsightsAndGroups", "Effect": "Allow",
         "Principal": {"Service": f"logs.{region}.amazonaws.com"},
         "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                    "kms:GenerateDataKey*", "kms:Describe*"],
         "Resource": "*",
         "Condition": {"ArnLike": {"kms:EncryptionContext:aws:logs:arn":
                                   f"arn:{partition}:logs:{region}:{account}:*"}}},
    ]})


def _key(ctx, kms, policy, spec):
    made = kms.create_key(
        Description=f"sim2real-xsvc {spec} key offered for query results",
        KeyUsage="ENCRYPT_DECRYPT", KeySpec=spec, Policy=policy,
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]

    def schedule(k=made["KeyId"]):
        try:
            _schedule_key_deletion(kms, KeyId=k, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    _on_cleanup(ctx, schedule)
    return made["Arn"]


def _delete_group_and_wait(ctx, logs, name):
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(ctx, f"removal of {name!r}", lambda: not any(
        g["logGroupName"] == name
        for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]), 10.0, 60.0)


def _group_kms(logs, name):
    for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]:
        if g["logGroupName"] == name:
            return g.get("kmsKeyId")
    raise AssertionError(f"log group {name!r} is not listed")


def _run_query(ctx, logs, group, start_s, marker):
    """Run one Insights query for ``marker`` until it completes; return its GetQueryResults."""
    qid = logs.start_query(
        logGroupName=group, startTime=start_s - 60, endTime=int(time.time()) + 60,
        queryString=f"fields @message | filter @message like /{marker}/",
    )["queryId"]

    def finished():
        res = logs.get_query_results(queryId=qid)
        return res if res["status"] in ("Complete", "Failed", "Cancelled", "Timeout") else None

    return _poll(ctx, "a finished Insights query", finished, 20.0, 120.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Associating an RSA key with the account's query-result resource is refused, and Insights
    queries still complete without reporting an encryption key; the same RSA key is refused on a
    log group that a symmetric key under the same policy then keys.
    """
    _FAILED_TEARDOWNS.clear()
    logs = ctx.client("logs")
    kms = ctx.client("kms")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    policy = _policy_for_logs(partition, ctx.account, ctx.region)
    query_results = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:query-result:*"

    rsa = _key(ctx, kms, policy, "RSA_4096")
    sym = _key(ctx, kms, policy, "SYMMETRIC_DEFAULT")

    group = ctx.unique_name("sim2real-xsvc-qr-rsa-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    _on_cleanup(ctx, lambda g=group: _delete_group_and_wait(ctx, logs, g))
    logs.create_log_stream(logGroupName=group, logStreamName="insights")

    marker = group.rsplit("-", 1)[-1] + "qr"
    start_s = int(time.time())
    logs.put_log_events(logGroupName=group, logStreamName="insights", logEvents=[
        {"timestamp": start_s * 1000, "message": f"query result line {marker}"}])

    refusal = _denied(
        lambda: logs.associate_kms_key(resourceIdentifier=query_results, kmsKeyId=rsa),
        lambda: logs.disassociate_kms_key(resourceIdentifier=query_results),
    )
    wanted = ("InvalidParameterException",
              "Invalid key usage specified, only encrypt/decrypt are supported.")
    assert refusal == wanted, (
        f"AssociateKmsKey of an RSA_4096 key with query results answered {refusal!r}, expected {wanted!r}")

    _poll(ctx, "the event to be searchable", lambda: logs.filter_log_events(
        logGroupName=group, filterPattern=f'"{marker}"')["events"])

    def matched():
        res = _run_query(ctx, logs, group, start_s, marker)
        assert res["status"] == "Complete", f"the Insights query ended {res['status']!r}"
        return res if res["results"] else None

    result = _poll(ctx, "an Insights result for the marker", matched, 30.0, 180.0)
    rows = [{f["field"]: f["value"] for f in row}["@message"] for row in result["results"]]
    assert rows == [f"query result line {marker}"], f"the query returned {rows!r}"
    assert "encryptionKey" not in result, (
        f"query results report encryptionKey {result.get('encryptionKey')!r} after the refused association")

    on_group = _denied(
        lambda: logs.associate_kms_key(logGroupName=group, kmsKeyId=rsa),
        lambda: logs.disassociate_kms_key(logGroupName=group),
    )
    assert on_group == wanted, (
        f"AssociateKmsKey of the same RSA_4096 key with a log group answered {on_group!r}, expected {wanted!r}")
    assert _group_kms(logs, group) is None, (
        f"after the refused association the group reports kmsKeyId {_group_kms(logs, group)!r}")

    logs.associate_kms_key(logGroupName=group, kmsKeyId=sym)
    keyed = _poll(ctx, "the group to report the symmetric key", lambda: _group_kms(logs, group) == sym)
    assert keyed is True, f"the group never reported the symmetric key; it reports {_group_kms(logs, group)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
