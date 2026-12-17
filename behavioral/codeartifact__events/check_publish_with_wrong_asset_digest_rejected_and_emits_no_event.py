"""publish-with-wrong-asset-digest-rejected-and-emits-no-event."""

from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-with-wrong-asset-digest-rejected-and-emits-no-event"
GROUP = "event-propagation"
SERVICES = ["codeartifact", "events"]

_WAIT_CAP_S = 150.0


def _budget_s(ctx, cap_s: float) -> float:
    """``cap_s``, cut to the runner's remaining time less a margin so the wait fails on its own."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 8.0))


def _gone_ok(undo, *codes: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _drop_domain(ca, domain: str) -> None:
    """DeleteDomain, backing off while the service still counts a repository in it."""
    for attempt in range(8):
        try:
            ca.delete_domain(domain=domain)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of a call that must be refused; a success raises, naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _drain(sqs, url: str, wait_s: int) -> list:
    """The event details one long poll returns, removed from the queue."""
    out = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=wait_s).get("Messages", []):
        detail = json.loads(msg["Body"])["detail"]
        if detail["packageName"] != "rule-probe":
            out.append(detail)
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


def _rule_live(ctx, ca, sqs, url: str, domain: str, repo: str) -> None:
    """Publish probe versions until one's event reaches the queue, so the rule is known to match."""
    for attempt in range(6):
        blob = f"probe {attempt}\n".encode()
        ca.publish_package_version(
            domain=domain, repository=repo, format="generic", namespace="sim2real-probe",
            package="rule-probe", packageVersion=f"0.0.{attempt}", assetContent=blob,
            assetName="probe.txt", assetSHA256=hashlib.sha256(blob).hexdigest())
        until = time.monotonic() + min(20.0, _budget_s(ctx, 20.0))
        while time.monotonic() < until:
            got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
            for msg in got.get("Messages", []):
                sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
                if json.loads(msg["Body"])["detail"]["packageName"] == "rule-probe":
                    return
    raise AssertionError("no probe publish reached the queue through the rule after 6 attempts")


@tags("axis:rejection", "cap:c2", "concern:eventing", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A generic publish whose declared SHA-256 differs from the bytes is refused, creates no version
    and emits no state change event, while a correct publish beside it does; corrected, it emits one.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/using-generic.html
    """
    ca = ctx.client("codeartifact")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    label = [{"key": "sim2real", "value": CHECK}]

    domain = ctx.unique_name("sim2real-xsvc-cadn-")
    ca.create_domain(domain=domain, tags=label)
    ctx.on_cleanup(lambda: _drop_domain(ca, domain))
    repo = ctx.unique_name("sim2real-xsvc-carn-")
    ca.create_repository(domain=domain, repository=repo, tags=label)
    ctx.on_cleanup(_gone_ok(lambda: ca.delete_repository(domain=domain, repository=repo),
                            "ResourceNotFoundException"))

    rule = ctx.unique_name("sim2real-xsvc-cadnrule-")
    pattern = {"source": ["aws.codeartifact"], "detail": {"domainName": [domain]}}
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_gone_ok(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-cadnq-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone_ok(lambda: sqs.delete_queue(QueueUrl=url),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    events.put_targets(Rule=rule, Targets=[{"Id": "watch", "Arn": queue_arn}])
    ctx.on_cleanup(_gone_ok(lambda: events.remove_targets(Rule=rule, Ids=["watch"]),
                            "ResourceNotFoundException"))
    _rule_live(ctx, ca, sqs, url, domain, repo)

    ns, package = "sim2real-digest", "evt-integrity"
    blob = b"bytes whose digest the caller misdeclares\n"
    true_digest = hashlib.sha256(blob).hexdigest()
    wrong_digest = hashlib.sha256(blob + b"!").hexdigest()

    def publish(version: str, content: bytes, digest: str):
        return ca.publish_package_version(
            domain=domain, repository=repo, format="generic", namespace=ns, package=package,
            packageVersion=version, assetContent=content, assetName="blob.bin", assetSHA256=digest)

    # Both digests derive from the fixed bytes above, so the message is the same on every run.
    got = _refusal(lambda: publish("3.0.0", blob, wrong_digest))
    assert got == ("ValidationException",
                   "The provided content hashes do not match the calculated content hashes. "
                   f"Hash algorithm 'SHA-256', Expected hash '{wrong_digest}', "
                   f"Actual hash '{true_digest}'"), f"the mismatched publish was refused with {got!r}"

    # The control publishes after the refusal, so its event is the barrier the refused one would beat.
    control = b"a correctly declared neighbour\n"
    sent = time.monotonic()
    publish("2.9.0", control, hashlib.sha256(control).hexdigest())
    seen: list = []
    deadline = sent + _budget_s(ctx, _WAIT_CAP_S)
    while not any(d["packageVersion"] == "2.9.0" for d in seen):
        left = deadline - time.monotonic()
        assert left > 0, f"the control publish delivered no event; received {seen!r}"
        seen.extend(_drain(sqs, url, max(1, min(10, int(left)))))
    latency = time.monotonic() - sent
    listed = [v["version"] for v in ca.list_package_versions(
        domain=domain, repository=repo, format="generic", namespace=ns,
        package=package)["versions"]]
    assert listed == ["2.9.0"], (
        f"after the refused 3.0.0 and the control 2.9.0, the package lists versions {listed!r}")

    hold_until = time.monotonic() + max(10.0, 3.0 * latency)
    while time.monotonic() < hold_until:
        seen.extend(_drain(sqs, url, 2))
    stray = [(d["packageVersion"], d["operationType"]) for d in seen
             if d["packageVersion"] != "2.9.0"]
    assert stray == [], f"events arrived for the refused version: {stray!r}"

    fixed = publish("3.0.0", blob, true_digest)
    assert (fixed["version"], fixed["status"]) == ("3.0.0", "Published"), (
        f"the corrected publish answered {(fixed['version'], fixed['status'])!r}")
    deadline = time.monotonic() + _budget_s(ctx, _WAIT_CAP_S)
    while not any(d["packageVersion"] == "3.0.0" for d in seen):
        left = deadline - time.monotonic()
        assert left > 0, "the corrected publish of 3.0.0 delivered no event"
        seen.extend(_drain(sqs, url, max(1, min(10, int(left)))))
    first = next(d for d in seen if d["packageVersion"] == "3.0.0")
    assert (first["operationType"], first["packageVersionState"],
            first["changes"]["assetsAdded"]) == ("Created", "Published", 1), (
        f"the corrected publish's event is "
        f"{(first['operationType'], first['packageVersionState'], first['changes'])!r}; the "
        f"refused attempt left nothing behind, so this is the version's creation")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
