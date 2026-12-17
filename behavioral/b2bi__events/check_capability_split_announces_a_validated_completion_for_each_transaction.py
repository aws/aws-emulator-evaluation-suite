"""capability-split-announces-a-validated-completion-for-each-transaction."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "capability-split-announces-a-validated-completion-for-each-transaction"
GROUP = "split-events"
SERVICES = ["b2bi", "events"]

_ORDERS = ("KX5512", "KX5513")


def _purchase_order() -> bytes:
    """An X12 4010 interchange batching two 850 transactions, orders KX5512 and KX5513."""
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
        "ST*850*5513",
        "BEG*00*SA*KX5513**20261201",
        "N1*ST*HARBOR SUPPLY DEPOT",
        "PO1*1*15*EA*7.80**VP*HINGE-4",
        "CTT*1",
        "SE*6*5513",
        "GE*2*6120",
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A two-transaction file dropped for a splitting capability is processed per transaction: both
    splits are announced as validated, each event's output holds that split's one transaction, and
    the file gets one 997 and one TA1 acknowledgement object.

    Reference: https://docs.aws.amazon.com/b2bi/latest/userguide/edi-split-overview.html
    Reference: https://docs.aws.amazon.com/b2bi/latest/userguide/eventbridge.html
    """
    b2bi = ctx.client("b2bi")
    events = ctx.client("events")
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    label = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-xsvc-b2bsplit-").lower()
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
            "Action": ["s3:GetObject", "s3:GetObjectAttributes", "s3:PutObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))
    payload = _purchase_order()

    queue = ctx.unique_name("sim2real-xsvc-b2bsplit-")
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
        name=ctx.unique_name("sim2real-xsvc-b2bsplit-"),
        inputConversion={"fromFormat": "X12", "formatOptions": {
            "x12": {"transactionSet": "X12_850", "version": "VERSION_4010"}},
            "advancedOptions": {"x12": {"splitOptions": {"splitBy": "TRANSACTION"}}}},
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
    rule = ctx.unique_name("sim2real-xsvc-b2bsplit-")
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
    s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration={"EventBridgeConfiguration": {}})
    profile_id = b2bi.create_profile(
        name=ctx.unique_name("sim2real-xsvc-b2bsplit-"), phone="+15555550142",
        businessName="Harbor Supply Depot", logging="DISABLED", tags=label)["profileId"]
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", profile_id), (
        f"profileId of {len(profile_id)} characters is off its model pattern")
    ctx.on_cleanup(_teardown(lambda: b2bi.delete_profile(profileId=profile_id),
                             "ResourceNotFoundException"))
    capability_id = b2bi.create_capability(
        name=ctx.unique_name("sim2real-xsvc-b2bsplit-"), type="edi",
        configuration={"edi": {
            "capabilityDirection": "INBOUND",
            "type": {"x12Details": {"transactionSet": "X12_850", "version": "VERSION_4010"}},
            "inputLocation": {"bucketName": bucket, "key": "inbox"},
            "outputLocation": {"bucketName": bucket, "key": "outbox"},
            "transformerId": transformer_id}},
        tags=label)["capabilityId"]
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", capability_id), (
        f"capabilityId of {len(capability_id)} characters is off its model pattern")
    ctx.on_cleanup(_teardown(lambda: b2bi.delete_capability(capabilityId=capability_id),
                             "ResourceNotFoundException"))
    part = b2bi.create_partnership(
        profileId=profile_id, name=ctx.unique_name("sim2real-xsvc-b2bsplit-"),
        email="edi-desk@example.com", capabilities=[capability_id], tags=label)
    partnership_id, tp = part["partnershipId"], part["tradingPartnerId"]
    for field in ("partnershipId", "tradingPartnerId"):
        assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", part[field]), (
            f"{field} of {len(part[field])} characters is off its model pattern")
    ctx.on_cleanup(_teardown(lambda: b2bi.delete_partnership(partnershipId=partnership_id),
                             "ResourceNotFoundException"))
    partnership_arn = part["partnershipArn"]
    assert re.fullmatch(rf"arn:[^:]+:b2bi:{re.escape(ctx.region)}:{ctx.account}:partnership/"
                        rf"{re.escape(partnership_id)}", partnership_arn), (
        "the partnershipArn does not name this region, account and partnership id")
    own = {transformer_arn, partnership_arn}
    drops = iter(range(1, 4))

    def _drop():
        name = f"batch-5512-{next(drops)}.edi"
        s3.put_object(Bucket=bucket, Key=f"inbox/{tp}/{name}", Body=payload)
        return name

    def _mine(name):
        """The file's events once both splits and both acknowledgements have arrived."""
        key = f"inbox/{tp}/{name}"
        found = [e for e in _drain(sqs, url, seen)
                 if e["detail"].get("input-file-s3-attributes", {}).get("object-key") == key]
        splits = {e["detail"]["split-attributes"]["split-number"] for e in found
                  if e["detail-type"] == "Transformation Completed"}
        acked = {e["detail"]["ack-x12-type"] for e in found
                 if e["detail-type"] == "Acknowledgement Completed"}
        return found if len(splits) >= 2 and {"X12_997", "TA1"} <= acked else []

    name, _ = _announced(_drop, _mine, wait_s=90.0)
    drop_key = f"inbox/{tp}/{name}"
    # Grade the file's events only once a marker put after them has also arrived on the rule.
    _settle(events, sqs, url, seen, probe, transformer_arn, ctx.unique_name("mark-"))
    found = [e for e in seen.values()
             if e["detail"].get("input-file-s3-attributes", {}).get("object-key") == drop_key]
    completed = [e for e in found if e["detail-type"] == "Transformation Completed"]
    numbers = sorted({e["detail"]["split-attributes"]["split-number"] for e in completed})
    assert numbers == [1, 2], f"split numbers announced: {numbers!r}; want 1 and 2"

    held: dict = {}
    for event in completed:
        number = event["detail"]["split-attributes"]["split-number"]
        assert own <= set(event["resources"]), (
            f"split {number} event resources {event['resources']!r} miss the transformer or "
            f"partnership")
        detail = event["detail"]
        assert detail["split-attributes"] == {
            "split-number": number, "total-split-count": 2, "split-is-valid": True}, (
            f"split {number} attributes {detail['split-attributes']!r}")
        assert detail["validation-status"] == "SUCCEEDED", (
            f"split {number} validation-status {detail.get('validation-status')!r}")
        assert detail["input-file-s3-attributes"]["object-key"] == drop_key, (
            f"split {number} names input {detail['input-file-s3-attributes']!r}")
        out = detail["output-file-s3-attributes"]
        assert out["bucket"] == bucket and out["object-key"].startswith(f"outbox/{tp}/"), (
            f"split {number} output written at {out!r}, outside the partner's output prefix")
        body = s3.get_object(Bucket=bucket, Key=out["object-key"])["Body"].read()
        assert len(body) == out["object-size-bytes"], (
            f"split {number} event says {out['object-size-bytes']} bytes; object holds {len(body)}")
        orders = sorted(order for order in _ORDERS if order.encode() in body)
        assert len(orders) == 1, f"split {number} output holds orders {orders!r}, not exactly one"
        held.setdefault(number, set()).update(orders)
    assert sorted(map(sorted, held.values())) == [[_ORDERS[0]], [_ORDERS[1]]], (
        f"the two splits must hold different orders; found {held!r}")

    # Every acknowledgement event names the original file, never a split of it.
    acked = [e for e in found if e["detail-type"] == "Acknowledgement Completed"]
    ack_types = sorted({e["detail"]["ack-x12-type"] for e in acked})
    assert ack_types == ["TA1", "X12_997"], f"acknowledgement types announced: {ack_types!r}"
    for event in acked:
        named = event["detail"]["input-file-s3-attributes"]
        assert named == {"bucket": bucket, "object-key": drop_key,
                         "object-size-bytes": len(payload)}, (
            f"the {event['detail']['ack-x12-type']} event names input {named!r}, not the "
            f"original {len(payload)}-byte file")
    listed = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=f"outbox/{tp}/ACK/")
    ack_keys = sorted(o["Key"] for page in listed for o in page.get("Contents", [])
                      if o["Key"].rsplit("/", 1)[-1].startswith(f"{name}."))
    assert [k.rsplit(".", 1)[-1] for k in ack_keys] == ["997", "TA1"], (
        f"acknowledgement objects for the split file: {ack_keys!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
