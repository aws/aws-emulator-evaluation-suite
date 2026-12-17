"""generic-version-create-archive-delete-each-emit-one-state-change-event."""

from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "generic-version-create-archive-delete-each-emit-one-state-change-event"
GROUP = "event-propagation"
SERVICES = ["codeartifact", "events"]

_DETAIL_TYPE = "CodeArtifact Package Version State Change"
_WAIT_CAP_S = 150.0
# Long enough for a second copy of one occurrence to surface beside the first.
_QUIET_S = 10.0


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


def _inbox(ctx, rule_arn: str) -> tuple[str, str]:
    """A queue that only this rule may send to."""
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-caq-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone_ok(lambda: sqs.delete_queue(QueueUrl=url),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    statement = {"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                 "Action": "sqs:SendMessage", "Resource": arn,
                 "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(
        {"Version": "2012-10-17", "Statement": [statement]})})
    return url, arn


def _collect(ctx, url: str, store: list, want, *, cap_s: float, what: str) -> None:
    """Receive into ``store`` until ``want(store)`` holds; raises naming what never came."""
    sqs = ctx.client("sqs")
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    while not want(store):
        left = deadline - time.monotonic()
        if left <= 0:
            seen = [(e["detail"].get("packageVersion"), e["detail"].get("operationType"))
                    for e in store]
            raise AssertionError(f"no event for {what} arrived within {cap_s}s; received {seen!r}")
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                  WaitTimeSeconds=max(1, min(10, int(left))))
        for msg in got.get("Messages", []):
            store.append(json.loads(msg["Body"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


def _of(store: list, op: str) -> list:
    """The distinct occurrences with ``operationType`` op, one per eventDeduplicationId."""
    seen: dict = {}
    for e in store:
        if e["detail"]["packageName"] != "rule-probe" and e["detail"]["operationType"] == op:
            seen.setdefault(e["detail"]["eventDeduplicationId"], e)
    return list(seen.values())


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


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Publishing, archiving and deleting one generic package version each deliver exactly one
    CodeArtifact state change event, typed Created, Updated and Deleted, with rising sequence numbers.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/monitoring-events.html
    """
    ca = ctx.client("codeartifact")
    events = ctx.client("events")
    label = [{"key": "sim2real", "value": CHECK}]

    domain = ctx.unique_name("sim2real-xsvc-cad-")
    ca.create_domain(domain=domain, tags=label)
    ctx.on_cleanup(lambda: _drop_domain(ca, domain))
    repo = ctx.unique_name("sim2real-xsvc-car-")
    repo_arn = ca.create_repository(domain=domain, repository=repo, tags=label)["repository"]["arn"]
    ctx.on_cleanup(_gone_ok(lambda: ca.delete_repository(domain=domain, repository=repo),
                            "ResourceNotFoundException"))

    rule = ctx.unique_name("sim2real-xsvc-carule-")
    pattern = {"source": ["aws.codeartifact"], "detail-type": [_DETAIL_TYPE],
               "detail": {"domainName": [domain]}}
    rule_arn = events.put_rule(Name=rule, EventPattern=json.dumps(pattern),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_gone_ok(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    url, queue_arn = _inbox(ctx, rule_arn)
    events.put_targets(Rule=rule, Targets=[{"Id": "inbox", "Arn": queue_arn}])
    ctx.on_cleanup(_gone_ok(lambda: events.remove_targets(Rule=rule, Ids=["inbox"]),
                            "ResourceNotFoundException"))
    _rule_live(ctx, ca, ctx.client("sqs"), url, domain, repo)

    namespace, package, version = "sim2real-ns", "evt-lifecycle", "2.4.0"
    body = b"generic asset written for a state change event\n"
    published = ca.publish_package_version(
        domain=domain, repository=repo, format="generic", namespace=namespace, package=package,
        packageVersion=version, assetContent=body, assetName="asset.txt",
        assetSHA256=hashlib.sha256(body).hexdigest())
    assert published["status"] == "Published", f"publish returned status {published['status']!r}"
    revision = ca.describe_package_version(
        domain=domain, repository=repo, format="generic", namespace=namespace, package=package,
        packageVersion=version)["packageVersion"]["revision"]

    store: list = []
    _collect(ctx, url, store, lambda s: _of(s, "Created"), cap_s=_WAIT_CAP_S, what="the publish")

    archived = ca.update_package_versions_status(
        domain=domain, repository=repo, format="generic", namespace=namespace, package=package,
        versions=[version], targetStatus="Archived")
    assert list(archived["successfulVersions"]) == [version] and not archived["failedVersions"], (
        f"archiving {version} answered {archived!r}")
    _collect(ctx, url, store, lambda s: _of(s, "Updated"), cap_s=_WAIT_CAP_S, what="the archive")

    deleted = ca.delete_package_versions(
        domain=domain, repository=repo, format="generic", namespace=namespace, package=package,
        versions=[version])
    assert list(deleted["successfulVersions"]) == [version] and not deleted["failedVersions"], (
        f"deleting {version} answered {deleted!r}")
    _collect(ctx, url, store, lambda s: _of(s, "Deleted"), cap_s=_WAIT_CAP_S, what="the delete")

    # A further copy of any occurrence would carry a new eventDeduplicationId and show up here.
    sqs = ctx.client("sqs")
    quiet_until = time.monotonic() + _QUIET_S
    while time.monotonic() < quiet_until:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        for msg in got.get("Messages", []):
            store.append(json.loads(msg["Body"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])

    ops = sorted(e["detail"]["operationType"] for e in {
        e["detail"]["eventDeduplicationId"]: e for e in store
        if e["detail"]["packageName"] != "rule-probe"}.values())
    assert ops == ["Created", "Deleted", "Updated"], (
        f"distinct occurrences by operationType were {ops!r}; one domain owner that also "
        f"administers the repository receives exactly one event per change")

    package_arn = repo_arn.replace(":repository/", ":package/", 1) + f"/generic/{namespace}/{package}"
    created, updated, gone = _of(store, "Created")[0], _of(store, "Updated")[0], _of(store, "Deleted")[0]
    for e in (created, updated, gone):
        d = e["detail"]
        assert (e["source"], e["detail-type"], e["account"], e["region"]) == (
            "aws.codeartifact", _DETAIL_TYPE, ctx.account, ctx.region), (
            f"envelope was {(e['source'], e['detail-type'], e['region'])!r}")
        assert e["resources"] == [package_arn], f"resources were {e['resources']!r}"
        assert (d["domainName"], d["domainOwner"], d["repositoryName"],
                d["repositoryAdministrator"]) == (domain, ctx.account, repo, ctx.account), (
            f"{d['operationType']} event names domain/repository {d['domainName']!r}/"
            f"{d['repositoryName']!r}")
        assert (d["packageFormat"], d["packageNamespace"], d["packageName"],
                d["packageVersion"]) == ("generic", namespace, package, version), (
            f"{d['operationType']} event names package "
            f"{(d['packageFormat'], d['packageNamespace'], d['packageName'], d['packageVersion'])!r}")

    c = created["detail"]
    assert (c["packageVersionState"], c["packageVersionRevision"]) == ("Published", revision), (
        f"Created event carries state {c['packageVersionState']!r}; its revision matches the "
        f"described one: {c['packageVersionRevision'] == revision}")
    assert c["changes"] == {"assetsAdded": 1, "assetsRemoved": 0, "assetsUpdated": 0,
                            "metadataUpdated": True, "statusChanged": True}, (
        f"Created event changes were {c['changes']!r}")
    u = updated["detail"]
    assert u["packageVersionState"] == "Archived", (
        f"Updated event carries state {u['packageVersionState']!r}, expected 'Archived'")
    assert u["changes"] == {"assetsAdded": 0, "assetsRemoved": 0, "assetsUpdated": 0,
                            "metadataUpdated": False, "statusChanged": True}, (
        f"Updated event changes were {u['changes']!r}")
    g = gone["detail"]
    assert g["packageVersionState"] == "Deleted", (
        f"Deleted event carries state {g['packageVersionState']!r}, expected 'Deleted'")
    assert g["changes"] == {"assetsAdded": 0, "assetsRemoved": 0, "assetsUpdated": 0,
                            "metadataUpdated": False, "statusChanged": True}, (
        f"Deleted event changes were {g['changes']!r}")

    seqs = [c["sequenceNumber"], u["sequenceNumber"], g["sequenceNumber"]]
    assert seqs[0] < seqs[1] < seqs[2], (
        f"sequence numbers for create, archive, delete were {seqs!r}; each later change on a "
        f"package carries a larger number")

    left = [v["version"] for v in ca.list_package_versions(
        domain=domain, repository=repo, format="generic", namespace=namespace,
        package=package)["versions"]]
    assert left == [], f"after its only version was deleted, the package lists versions {left!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
