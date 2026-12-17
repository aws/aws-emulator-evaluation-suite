"""unparseable-input-job-emits-transformation-failed-not-completed."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unparseable-input-job-emits-transformation-failed-not-completed"
GROUP = "transformation-rejected-events"
SERVICES = ["b2bi", "events"]

_SOURCE_KEY = "drop/order-5512.edi"
_TARGET_PREFIX = "results/"
_BROKEN_KEY = "drop/memo-5512.txt"
_BROKEN = b"PLAIN TEXT MEMO, NOT AN INTERCHANGE\n"


def _purchase_order() -> bytes:
    """A single-transaction X12 4010 interchange: one 850 for order KX5512."""
    header = "*".join([
        "ISA", "00", "".ljust(10), "00", "".ljust(10), "ZZ", "HARBORSUPPLY".ljust(15), "ZZ",
        "GLENFIELDMFG".ljust(15), "261201", "1130", "U", "00401", "000006120", "0", "T", ">",
    ])
    body = [
        header,
        "GS*PO*HARBORSUPPLY*GLENFIELDMFG*20261201*1130*6120*X*004010",
        "ST*850*5512",
        "BEG*00*SA*KX5512**20261201",
        "N1*ST*HARBOR SUPPLY DEPOT",
        "PO1*1*40*EA*2.10**VP*WASHER-10",
        "CTT*1",
        "SE*6*5512",
        "GE*1*6120",
        "IEA*1*000006120",
    ]
    return "".join(f"{seg}~\n" for seg in body).encode("ascii")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_rule(events, rule):
    events.remove_targets(Rule=rule, Ids=["inbox"])
    events.delete_rule(Name=rule)


def _cap(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _until(read, done, *, budget_s, what):
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _drain(sqs, url, into):
    """Move every event waiting on the queue into ``into`` (a dict keyed by event id)."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    for msg in got.get("Messages", []):
        event = json.loads(msg["Body"])
        into[event["id"]] = event
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return list(into.values())


def _awaited(read, done, budget_s):
    """``read()`` once it satisfies ``done``; None when ``budget_s`` runs out first."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            return None
        time.sleep(1.0)


def _announced(attempt, match, *, tries=3, wait_s=60.0):
    """Repeat ``attempt`` (at most ``tries`` runs) until ``match`` sees one run's events.

    B2B Data Interchange delivers its events best effort, so one run's events may never arrive.
    """
    runs = []
    for _ in range(tries):
        ref = attempt()
        runs.append(ref)
        got = _awaited(lambda: match(ref), bool, wait_s)
        if got:
            return ref, got
    raise AssertionError(f"no event announced any of {tries} runs: {runs!r}")


def _route_ready(events, sqs, url, seen, source, arn):
    """Return once the rule delivers: a probe event from ``source`` naming ``arn`` reached the queue."""
    for attempt in range(8):
        sent = events.put_events(Entries=[{
            "Source": source, "DetailType": "route probe", "Resources": [arn],
            "Detail": json.dumps({"attempt": attempt})}])
        assert sent["FailedEntryCount"] == 0, f"the probe event was refused: {sent['Entries']!r}"
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if any(e["source"] == source for e in _drain(sqs, url, seen)):
                return
    raise AssertionError("the rule delivered none of 8 probe events to the queue")


def _settle(events, sqs, url, seen, source, arn, mark):
    """Return once a marker event put now reached the queue: an ordering barrier for counting."""
    for attempt in range(3):
        sent = events.put_events(Entries=[{
            "Source": source, "DetailType": "settle mark", "Resources": [arn],
            "Detail": json.dumps({"mark": mark, "attempt": attempt})}])
        assert sent["FailedEntryCount"] == 0, f"the marker event was refused: {sent['Entries']!r}"
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if any(e["detail"].get("mark") == mark for e in _drain(sqs, url, seen)):
                return
    raise AssertionError("the rule delivered none of 3 marker events to the queue")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A job whose input is not an X12 interchange fails and is announced by Transformation Failed
    with FILE_TRANSFORM_FAILED, never Completed by the time its valid twin's completion and a later
    marker arrive on the same rule.

    Reference: https://docs.aws.amazon.com/b2bi/latest/userguide/eventbridge.html
    """
    b2bi = ctx.client("b2bi")
    events = ctx.client("events")
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    label = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-xsvc-b2bfail-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": label})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "EdiService",
            "Effect": "Allow",
            "Principal": {"Service": "b2bi.amazonaws.com"},
            "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))
    payload = _purchase_order()
    s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=payload)
    s3.put_object(Bucket=bucket, Key=_BROKEN_KEY, Body=_BROKEN)

    queue = ctx.unique_name("sim2real-xsvc-b2bfail-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(queue)}", url), (
        "the queue URL does not end in this account and the queue name sent")
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue)}", queue_arn), (
        "the QueueArn does not name this region, account and queue")

    created = b2bi.create_transformer(
        name=ctx.unique_name("sim2real-xsvc-b2bfail-"),
        inputConversion={"fromFormat": "X12", "formatOptions": {
            "x12": {"transactionSet": "X12_850", "version": "VERSION_4010"}}},
        mapping={"templateLanguage": "JSONATA", "template": "$"},
        tags=label,
    )
    transformer_id, transformer_arn = created["transformerId"], created["transformerArn"]
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", transformer_id), (
        f"transformerId of {len(transformer_id)} characters is off its model pattern")
    assert re.fullmatch(rf"arn:[^:]+:b2bi:{re.escape(ctx.region)}:{ctx.account}:transformer/"
                        rf"{re.escape(transformer_id)}", transformer_arn), (
        "the transformerArn does not name this region, account and transformer id")
    ctx.on_cleanup(_teardown(lambda: b2bi.delete_transformer(transformerId=transformer_id),
                             "ResourceNotFoundException"))

    probe = "sim2real.route-" + ctx.unique_name("")
    rule = ctx.unique_name("sim2real-xsvc-b2bfail-")
    rule_arn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps({"source": ["aws.b2bi", probe], "resources": [transformer_arn]}),
        State="ENABLED",
        Tags=label,
    )["RuleArn"]
    assert re.fullmatch(rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:rule/"
                        rf"{re.escape(rule)}", rule_arn), (
        "the RuleArn does not name this region, account and rule on the default bus")
    ctx.on_cleanup(_teardown(lambda: _drop_rule(events, rule), "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    events.put_targets(Rule=rule, Targets=[{"Id": "inbox", "Arn": queue_arn}])
    # A new rule drops events until it takes effect; prove it delivers before any job runs.
    seen: dict = {}
    _route_ready(events, sqs, url, seen, probe, transformer_arn)

    b2bi.update_transformer(transformerId=transformer_id, status="active")

    def _start(key):
        jid = b2bi.start_transformer_job(
            inputFile={"bucketName": bucket, "key": key},
            outputLocation={"bucketName": bucket, "key": _TARGET_PREFIX},
            transformerId=transformer_id, clientToken=ctx.unique_name("start-"),
        )["transformerJobId"]
        assert re.fullmatch(r"[a-zA-Z0-9_-]{25}", jid), (
            f"transformerJobId of {len(jid)} characters is off its model pattern")
        return jid

    def _end(jid):
        return _until(lambda: b2bi.get_transformer_job(transformerId=transformer_id,
                                                       transformerJobId=jid),
                      lambda j: j["status"] != "running", budget_s=_cap(ctx, 240.0),
                      what="the end of the transformer job")
    def _for(found, job_id, kind):
        return [e for e in found
                if e["detail-type"] == kind and e["detail"].get("transformer-job-id") == job_id]

    def _job(key, outcome):
        def run_once():
            jid = _start(key)
            ended = _end(jid)
            assert ended["status"] == outcome, (
                f"the job on {key!r} ended {ended['status']!r} with outputs "
                f"{ended['outputFiles']!r}: {ended.get('message')!r}")
            return jid, ended
        return run_once

    # One job at a time: the unparseable input first, then its valid twin on the same rule.
    (bad, bad_job), _ = _announced(
        _job(_BROKEN_KEY, "failed"),
        lambda ref: _for(_drain(sqs, url, seen), ref[0], "Transformation Failed"))
    assert bad_job["outputFiles"] == [], f"the failed job lists outputs {bad_job['outputFiles']!r}"
    (good, _), _ = _announced(
        _job(_SOURCE_KEY, "succeeded"),
        lambda ref: _for(_drain(sqs, url, seen), ref[0], "Transformation Completed"))

    # Graded window: the twin started only after the failed job ended and its completion arrived;
    # a marker put after that must arrive too. Only events seen by then are graded.
    _settle(events, sqs, url, seen, probe, transformer_arn, ctx.unique_name("mark-"))
    failures = _for(seen.values(), bad, "Transformation Failed")
    assert failures, "the failed job's Transformation Failed event is gone from the collected events"
    for failure in failures:
        assert failure["resources"] == [transformer_arn], (
            f"failure event resources {failure['resources']!r} do not name only the transformer")
        detail = failure["detail"]
        assert detail["failure-code"] == "FILE_TRANSFORM_FAILED", (
            f"failure-code is {detail.get('failure-code')!r}")
        assert detail["failure-message"] == bad_job["message"], (
            f"the event's failure-message {detail.get('failure-message')!r} differs from the "
            f"job's {bad_job['message']!r}")
        assert detail["input-file-s3-attributes"] == {
            "bucket": bucket, "object-key": _BROKEN_KEY, "object-size-bytes": len(_BROKEN)}, (
            f"failure event input attributes {detail['input-file-s3-attributes']!r}")
        assert (detail["ack-generation-status"], detail["validation-status"]) == (
            "NOT_ATTEMPTED", "NOT_ATTEMPTED"), (
            f"failure event ack/validation status {detail.get('ack-generation-status')!r}/"
            f"{detail.get('validation-status')!r}")
        assert "output-file-s3-attributes" not in detail, (
            f"failure event names an output: {detail!r}")

    stray = [e["detail-type"] for e in seen.values()
             if e["detail"].get("transformer-job-id") == bad
             and e["detail-type"] != "Transformation Failed"]
    assert stray == [], f"the failed job was also announced as {stray!r}"
    assert _for(seen.values(), good, "Transformation Failed") == [], (
        "the valid twin was announced as failed")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
