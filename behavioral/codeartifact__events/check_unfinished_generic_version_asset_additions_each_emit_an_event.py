"""unfinished-generic-version-asset-additions-each-emit-an-event."""

from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unfinished-generic-version-asset-additions-each-emit-an-event"
GROUP = "event-propagation"
SERVICES = ["codeartifact", "events"]

TYPE = "CodeArtifact Package Version State Change"
LIMIT_S = 180.0
# A duplicate occurrence of a change would carry a fresh eventDeduplicationId; wait this long for one.
TAIL_S = 12.0


def _window(ctx, want: float) -> float:
    """``want`` seconds, kept inside the runner's remaining budget."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(2.0, min(want, left - 10.0))


def _delete_or_gone(fn, *missing: str):
    """Teardown for ``fn``; a code outside ``missing`` propagates."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as err:
            if err.response["Error"]["Code"] not in missing:
                raise

    return run_it


def _drop_domain(ca, domain: str) -> None:
    """DeleteDomain with backoff while a just-deleted repository still holds it."""
    for attempt in range(8):
        try:
            ca.delete_domain(domain=domain)
            return
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 7:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 20.0))


def _gather(sqs, url: str, pile: list, wait_s: int) -> None:
    """Append one receive's event bodies to ``pile``, deleting each message."""
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=wait_s).get("Messages", []):
        pile.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


def _changes_of(pile: list, package: str) -> dict:
    """eventDeduplicationId -> detail, for ``package``."""
    return {e["detail"]["eventDeduplicationId"]: e["detail"] for e in pile
            if e["detail"]["packageName"] == package}


def _expect(ctx, sqs, url: str, pile: list, package: str, count: int, label: str) -> None:
    """Receive until ``package`` has ``count`` distinct occurrences, or fail listing what came."""
    stop = time.monotonic() + _window(ctx, LIMIT_S)
    while len(_changes_of(pile, package)) < count:
        remaining = stop - time.monotonic()
        if remaining <= 0:
            have = sorted((d["operationType"], d["packageVersionState"])
                          for d in _changes_of(pile, package).values())
            raise AssertionError(f"{label} not delivered within {LIMIT_S}s; occurrences {have!r}")
        _gather(sqs, url, pile, max(1, min(10, int(remaining))))


def _send(ca, domain, repo, namespace, package, version, name: str, unfinished: bool) -> dict:
    """Publish one check-written asset into the version, leaving it Unfinished when asked."""
    data = f"{name} of {package} {version}\n".encode()
    return ca.publish_package_version(
        domain=domain, repository=repo, format="generic", namespace=namespace, package=package,
        packageVersion=version, assetContent=data, assetName=name,
        assetSHA256=hashlib.sha256(data).hexdigest(), unfinished=unfinished)


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Each asset added to a generic version delivers its own state change event: Unfinished while
    the version is held open, Published with statusChanged once the last asset finishes it.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/monitoring-events.html
    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/using-generic.html
    """
    ca = ctx.client("codeartifact")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    tagging = [{"key": "sim2real", "value": CHECK}]

    domain = ctx.unique_name("sim2real-xsvc-uad-").lower()
    ca.create_domain(domain=domain, tags=tagging)
    ctx.on_cleanup(lambda: _drop_domain(ca, domain))
    repo = ctx.unique_name("sim2real-xsvc-uar-")
    ca.create_repository(domain=domain, repository=repo, tags=tagging)
    ctx.on_cleanup(_delete_or_gone(lambda: ca.delete_repository(domain=domain, repository=repo),
                                   "ResourceNotFoundException"))

    rule = ctx.unique_name("sim2real-xsvc-uarule-")
    rule_arn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps({"source": ["aws.codeartifact"], "detail-type": [TYPE],
                                 "detail": {"domainName": [domain], "repositoryName": [repo]}}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_delete_or_gone(lambda: events.delete_rule(Name=rule),
                                   "ResourceNotFoundException"))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-uaq-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_delete_or_gone(lambda: sqs.delete_queue(QueueUrl=url),
                                   "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    events.put_targets(Rule=rule, Targets=[{"Id": "assets", "Arn": queue_arn}])
    ctx.on_cleanup(_delete_or_gone(lambda: events.remove_targets(Rule=rule, Ids=["assets"]),
                                   "ResourceNotFoundException"))

    pile: list = []
    # A new rule takes a while to start matching; publish pilot versions until one is delivered.
    for n in range(6):
        _send(ca, domain, repo, "sim2real-pilot", "pilot", f"0.{n}.1", "pilot.txt", False)
        stop = time.monotonic() + _window(ctx, 25.0)
        while time.monotonic() < stop and not _changes_of(pile, "pilot"):
            _gather(sqs, url, pile, 5)
        if _changes_of(pile, "pilot"):
            break
    assert _changes_of(pile, "pilot"), "no pilot publish was delivered through the rule in 6 tries"

    namespace, package, version = "sim2real-dist", "firmware", "7.2.0"
    names = ["part-a.bin", "part-b.bin", "manifest.txt"]
    states = []
    for i, name in enumerate(names):
        last = i == len(names) - 1
        answer = _send(ca, domain, repo, namespace, package, version, name, unfinished=not last)
        states.append(answer["status"])
        # Each addition is awaited before the next, so every event is tied to one asset.
        _expect(ctx, sqs, url, pile, package, i + 1, f"the event for asset {name!r}")
    assert states == ["Unfinished", "Unfinished", "Published"], (
        f"PublishPackageVersion statuses were {states!r}")

    tail_until = time.monotonic() + TAIL_S
    while time.monotonic() < tail_until:
        _gather(sqs, url, pile, 2)

    seen = sorted(_changes_of(pile, package).values(), key=lambda d: d["sequenceNumber"])
    shape = [(d["operationType"], d["packageVersionState"], d["changes"]["assetsAdded"],
              d["changes"]["assetsRemoved"], d["changes"]["assetsUpdated"],
              d["changes"]["statusChanged"]) for d in seen]
    assert shape == [
        ("Created", "Unfinished", 1, 0, 0, True),
        ("Updated", "Unfinished", 1, 0, 0, False),
        ("Updated", "Published", 1, 0, 0, True),
    ], f"events by sequence were {shape!r}"
    seqs = [d["sequenceNumber"] for d in seen]
    assert len(set(seqs)) == 3, f"three changes shared sequence numbers {seqs!r}"
    revisions = [d["packageVersionRevision"] for d in seen]
    assert len(set(revisions)) == 3, "each asset addition must leave a distinct revision"
    for d in seen:
        assert (d["packageVersion"], d["packageNamespace"], d["repositoryName"]) == (
            version, namespace, repo), (
            f"event named version {d['packageVersion']!r} in {d['repositoryName']!r}")

    described = ca.describe_package_version(
        domain=domain, repository=repo, format="generic", namespace=namespace, package=package,
        packageVersion=version)["packageVersion"]
    assert described["status"] == "Published", f"described status was {described['status']!r}"
    assert described["revision"] == revisions[-1], (
        "the last event's revision is not the revision DescribePackageVersion reports")
    assets = sorted(a["name"] for a in ca.list_package_version_assets(
        domain=domain, repository=repo, format="generic", namespace=namespace, package=package,
        packageVersion=version)["assets"])
    assert assets == sorted(names), f"the version lists assets {assets!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
