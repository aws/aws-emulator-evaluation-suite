"""dispose-with-a-mismatched-expected-status-rejected-and-emits-no-event."""

from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dispose-with-a-mismatched-expected-status-rejected-and-emits-no-event"
GROUP = "event-propagation"
SERVICES = ["codeartifact", "events"]

DETAIL = "CodeArtifact Package Version State Change"
CAP_S = 180.0
# Listen this long after the last wanted event for one the refused version should not produce.
HUSH_S = 12.0


def _bounded(ctx, seconds: float) -> float:
    """``seconds``, trimmed to end before the runner's budget does."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(2.0, min(seconds, left - 10.0))


def _tolerant(fn, *not_found: str):
    """Teardown running ``fn``; any code but the not-found ones re-raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as err:
            if err.response["Error"]["Code"] not in not_found:
                raise

    return call


def _retire_domain(ca, domain: str) -> None:
    """DeleteDomain, retried with backoff while it still sees a repository being removed."""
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


def _take(sqs, url: str, bag: list, wait_s: int) -> None:
    """Receive once into ``bag`` and acknowledge each message."""
    for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                 WaitTimeSeconds=wait_s).get("Messages", []):
        bag.append(json.loads(m["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])


def _await(ctx, sqs, url: str, bag: list, ok, label: str) -> None:
    """Receive until ``ok(bag)``; raise with what did arrive once the cap passes."""
    stop = time.monotonic() + _bounded(ctx, CAP_S)
    while not ok(bag):
        remaining = stop - time.monotonic()
        if remaining <= 0:
            arrived = sorted({(e["detail"].get("packageVersion"), e["detail"].get("operationType"),
                               e["detail"].get("packageVersionState")) for e in bag})
            raise AssertionError(f"{label} not delivered within {CAP_S}s; arrived {arrived!r}")
        _take(sqs, url, bag, max(1, min(10, int(remaining))))


def _states(bag: list, package: str, version: str) -> dict:
    """eventDeduplicationId -> packageVersionState for one version's events."""
    return {e["detail"]["eventDeduplicationId"]: e["detail"]["packageVersionState"] for e in bag
            if e["detail"]["packageName"] == package and e["detail"]["packageVersion"] == version}


def _rule_in_force(ctx, ca, sqs, url: str, domain: str, repo: str) -> None:
    """A new rule matches only after a delay: publish canary versions until one is delivered."""
    for n in range(6):
        blob = f"canary {n}\n".encode()
        ca.publish_package_version(
            domain=domain, repository=repo, format="generic", namespace="sim2real-canary",
            package="canary", packageVersion=f"0.{n}.0", assetContent=blob,
            assetName="canary.txt", assetSHA256=hashlib.sha256(blob).hexdigest())
        got: list = []
        stop = time.monotonic() + _bounded(ctx, 25.0)
        while time.monotonic() < stop:
            _take(sqs, url, got, 5)
            if any(e["detail"]["packageName"] == "canary" for e in got):
                return
    raise AssertionError("six canary publishes in a row were not delivered through the rule")


def _status(ca, domain: str, repo: str, namespace: str, package: str, version: str) -> str:
    """The version's status as DescribePackageVersion reports it."""
    return ca.describe_package_version(
        domain=domain, repository=repo, format="generic", namespace=namespace, package=package,
        packageVersion=version)["packageVersion"]["status"]


@tags("axis:rejection", "cap:c2", "concern:eventing", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Dispose expecting Archived over an archived and a published version disposes neither
    (SKIPPED, MISMATCHED_STATUS) and emits no event; each disposed with its true status emits one.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/monitoring-events.html
    """
    ca = ctx.client("codeartifact")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    tagset = [{"key": "sim2real", "value": CHECK}]

    domain = ctx.unique_name("sim2real-xsvc-dsd-").lower()
    ca.create_domain(domain=domain, tags=tagset)
    ctx.on_cleanup(lambda: _retire_domain(ca, domain))
    repo = ctx.unique_name("sim2real-xsvc-dsr-")
    ca.create_repository(domain=domain, repository=repo, tags=tagset)
    ctx.on_cleanup(_tolerant(lambda: ca.delete_repository(domain=domain, repository=repo),
                             "ResourceNotFoundException"))

    rule = ctx.unique_name("sim2real-xsvc-dsrule-")
    rule_arn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps({"source": ["aws.codeartifact"], "detail-type": [DETAIL],
                                 "detail": {"domainName": [domain]}}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_tolerant(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-dsq-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_tolerant(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    events.put_targets(Rule=rule, Targets=[{"Id": "disposals", "Arn": queue_arn}])
    ctx.on_cleanup(_tolerant(lambda: events.remove_targets(Rule=rule, Ids=["disposals"]),
                             "ResourceNotFoundException"))
    _rule_in_force(ctx, ca, sqs, url, domain, repo)

    namespace, package, live, shelved = "sim2real-ops", "tooling", "4.0.0", "3.9.0"
    for version in (shelved, live):
        blob = f"{package} build {version}\n".encode()
        out = ca.publish_package_version(
            domain=domain, repository=repo, format="generic", namespace=namespace, package=package,
            packageVersion=version, assetContent=blob, assetName="build.txt",
            assetSHA256=hashlib.sha256(blob).hexdigest())
        assert out["status"] == "Published", f"publishing {version} answered {out['status']!r}"
    archived = ca.update_package_versions_status(
        domain=domain, repository=repo, format="generic", namespace=namespace, package=package,
        versions=[shelved], targetStatus="Archived")
    assert sorted(archived["successfulVersions"]) == [shelved] and not archived["failedVersions"], (
        f"archiving {shelved} answered {archived!r}")

    bag: list = []
    _await(ctx, sqs, url, bag,
           lambda b: "Archived" in _states(b, package, shelved).values()
           and "Published" in _states(b, package, live).values(),
           "the publish and archive events")
    before = {v: set(_states(bag, package, v)) for v in (shelved, live)}

    mixed = ca.dispose_package_versions(
        domain=domain, repository=repo, format="generic", namespace=namespace, package=package,
        versions=[shelved, live], expectedStatus="Archived")
    assert mixed["successfulVersions"] == {}, (
        f"one mismatched version still let {sorted(mixed['successfulVersions'])!r} be disposed")
    assert mixed["failedVersions"] == {
        shelved: {"errorCode": "SKIPPED", "errorMessage": f"version {shelved} is skipped"},
        live: {"errorCode": "MISMATCHED_STATUS",
               "errorMessage": "current status: Published, expected status: Archived"},
    }, f"failedVersions were {mixed['failedVersions']!r}"
    held = (_status(ca, domain, repo, namespace, package, shelved),
            _status(ca, domain, repo, namespace, package, live))
    assert held == ("Archived", "Published"), f"after the refused dispose the statuses were {held!r}"

    one = ca.dispose_package_versions(
        domain=domain, repository=repo, format="generic", namespace=namespace, package=package,
        versions=[shelved], expectedStatus="Archived")
    assert one["failedVersions"] == {} and sorted(one["successfulVersions"]) == [shelved] and (
        one["successfulVersions"][shelved]["status"] == "Disposed"), (
        f"disposing only the archived version answered {one!r}")
    # The archived version's Disposed event, sent after the refused call, bounds its absence.
    _await(ctx, sqs, url, bag, lambda b: "Disposed" in _states(b, package, shelved).values(),
           "the Disposed event of the archived version")
    hush_until = time.monotonic() + HUSH_S
    while time.monotonic() < hush_until:
        _take(sqs, url, bag, 2)
    fresh = {v: sorted(s for k, s in _states(bag, package, v).items() if k not in before[v])
             for v in (shelved, live)}
    assert fresh == {shelved: ["Disposed"], live: []}, (
        f"new event states per version after the refused and the accepted dispose were {fresh!r}; "
        f"only the accepted dispose emits one")

    fixed = ca.dispose_package_versions(
        domain=domain, repository=repo, format="generic", namespace=namespace, package=package,
        versions=[live], expectedStatus="Published")
    assert fixed["failedVersions"] == {} and sorted(fixed["successfulVersions"]) == [live], (
        f"disposing {live} with its true status answered {fixed!r}")
    _await(ctx, sqs, url, bag, lambda b: "Disposed" in _states(b, package, live).values(),
           "the Disposed event of the corrected dispose")

    disposed = [e["detail"] for e in bag if e["detail"]["packageName"] == package
                and e["detail"]["packageVersionState"] == "Disposed"]
    for d in disposed:
        assert (d["operationType"], d["repositoryName"], d["changes"]["statusChanged"]) == (
            "Updated", repo, True), (
            f"Disposed event for {d['packageVersion']!r} had operationType {d['operationType']!r}, "
            f"repository {d['repositoryName']!r}, changes {d['changes']!r}")
    by_version = sorted({d["packageVersion"] for d in disposed})
    assert by_version == sorted([shelved, live]), f"Disposed events named versions {by_version!r}"
    final = _status(ca, domain, repo, namespace, package, live)
    assert final == "Disposed", f"the corrected dispose left the version in status {final!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
