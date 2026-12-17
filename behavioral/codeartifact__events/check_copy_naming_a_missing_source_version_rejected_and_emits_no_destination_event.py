"""copy-naming-a-missing-source-version-rejected-and-emits-no-destination-event."""

from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-naming-a-missing-source-version-rejected-and-emits-no-destination-event"
GROUP = "event-propagation"
SERVICES = ["codeartifact", "events"]

KIND = "CodeArtifact Package Version State Change"
EVENT_CAP_S = 180.0
# Long enough for an event of the refused copy, or a second copy of one, to surface.
QUIET_S = 12.0


def _cap(ctx, seconds: float) -> float:
    """``seconds``, cut so a wait ends before the runner's budget runs out."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(2.0, min(seconds, left - 10.0))


def _guarded(fn, *absent_codes: str):
    """A teardown calling ``fn``; only the listed not-found codes mean it was already gone."""

    def teardown() -> None:
        try:
            fn()
        except ClientError as err:
            if err.response["Error"]["Code"] not in absent_codes:
                raise

    return teardown


def _domain_teardown(ca, domain: str):
    """Delete the domain once it no longer counts the deleted repositories."""

    def teardown() -> None:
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

    return teardown


def _refused(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; raises if it succeeds."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _receive(sqs, url: str, sink: list, wait_s: int) -> None:
    """Move whatever one receive returns into ``sink`` and delete it from the queue."""
    for message in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=wait_s).get("Messages", []):
        sink.append(json.loads(message["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=message["ReceiptHandle"])


def _until(ctx, sqs, url: str, sink: list, ready, label: str) -> None:
    """Receive until ``ready(sink)``; raise naming the missing delivery when the cap passes."""
    stop = time.monotonic() + _cap(ctx, EVENT_CAP_S)
    while not ready(sink):
        remaining = stop - time.monotonic()
        if remaining <= 0:
            summary = sorted({(e["detail"].get("repositoryName"), e["detail"].get("packageName"),
                               e["detail"].get("operationType")) for e in sink})
            raise AssertionError(f"{label} never arrived within {EVENT_CAP_S}s; got {summary!r}")
        _receive(sqs, url, sink, max(1, min(10, int(remaining))))


def _occurrences(sink: list, repo: str, package: str) -> dict:
    """eventDeduplicationId -> event, for ``package`` events naming repository ``repo``."""
    return {e["detail"]["eventDeduplicationId"]: e for e in sink
            if e["detail"]["repositoryName"] == repo and e["detail"]["packageName"] == package}


def _publish(ca, domain: str, repo: str, namespace: str, package: str, version: str) -> dict:
    """One generic version with a single text asset of check-written bytes."""
    blob = f"{namespace}/{package}@{version}\n".encode()
    return ca.publish_package_version(
        domain=domain, repository=repo, format="generic", namespace=namespace, package=package,
        packageVersion=version, assetContent=blob, assetName="content.txt",
        assetSHA256=hashlib.sha256(blob).hexdigest())


def _routed(ctx, ca, sqs, url: str, domain: str, repo: str, sink: list) -> None:
    """A fresh rule starts matching only after a delay; republish a probe until it is delivered."""
    for n in range(6):
        _publish(ca, domain, repo, "sim2real-probe", "probe", f"1.0.{n}")
        stop = time.monotonic() + _cap(ctx, 25.0)
        while time.monotonic() < stop:
            _receive(sqs, url, sink, 5)
            if _occurrences(sink, repo, "probe"):
                return
    raise AssertionError("no probe publish was delivered through the rule in 6 attempts")


@tags("axis:rejection", "cap:c2", "concern:eventing", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A copy naming a present and a missing source version copies neither (SKIPPED and NOT_FOUND)
    and delivers no destination event; the same copy without the missing version emits one Created.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/copy-package.html
    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/monitoring-events.html
    """
    ca = ctx.client("codeartifact")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    label = [{"key": "sim2real", "value": CHECK}]

    domain = ctx.unique_name("sim2real-xsvc-cpd-").lower()
    ca.create_domain(domain=domain, tags=label)
    ctx.on_cleanup(_domain_teardown(ca, domain))
    source = ctx.unique_name("sim2real-xsvc-cps-")
    ca.create_repository(domain=domain, repository=source, tags=label)
    ctx.on_cleanup(_guarded(lambda: ca.delete_repository(domain=domain, repository=source),
                            "ResourceNotFoundException"))
    target = ctx.unique_name("sim2real-xsvc-cpt-")
    target_arn = ca.create_repository(domain=domain, repository=target,
                                      tags=label)["repository"]["arn"]
    ctx.on_cleanup(_guarded(lambda: ca.delete_repository(domain=domain, repository=target),
                            "ResourceNotFoundException"))

    rule = ctx.unique_name("sim2real-xsvc-cprule-")
    rule_arn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps({"source": ["aws.codeartifact"], "detail-type": [KIND],
                                 "detail": {"domainName": [domain]}}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_guarded(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-cpq-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_guarded(lambda: sqs.delete_queue(QueueUrl=url),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    events.put_targets(Rule=rule, Targets=[{"Id": "copies", "Arn": queue_arn}])
    ctx.on_cleanup(_guarded(lambda: events.remove_targets(Rule=rule, Ids=["copies"]),
                            "ResourceNotFoundException"))

    namespace, package, present, missing = "sim2real-promo", "artifact", "3.1.0", "9.9.9"
    sink: list = []
    _routed(ctx, ca, sqs, url, domain, source, sink)
    published = _publish(ca, domain, source, namespace, package, present)
    assert published["status"] == "Published", f"source publish answered {published['status']!r}"
    _until(ctx, sqs, url, sink, lambda s: _occurrences(s, source, package),
           "the source publish event")

    refused = ca.copy_package_versions(
        domain=domain, sourceRepository=source, destinationRepository=target, format="generic",
        namespace=namespace, package=package, versions=[present, missing])
    assert refused["successfulVersions"] == {}, (
        f"a copy naming a missing version still copied {sorted(refused['successfulVersions'])!r}")
    assert refused["failedVersions"] == {
        present: {"errorCode": "SKIPPED", "errorMessage": f"Version {present} was skipped"},
        missing: {"errorCode": "NOT_FOUND", "errorMessage": f"Could not find version {missing}"},
    }, f"failedVersions were {refused['failedVersions']!r}"

    absent = _refused(lambda: ca.list_package_versions(
        domain=domain, repository=target, format="generic", namespace=namespace, package=package))
    assert absent == (
        "ResourceNotFoundException",
        f"The generic package '{package}' with namespace '{namespace}' does not exist in "
        f"repository '{target}'."), f"after the refused copy the destination answered {absent!r}"

    copied = ca.copy_package_versions(
        domain=domain, sourceRepository=source, destinationRepository=target, format="generic",
        namespace=namespace, package=package, versions=[present])
    assert copied["failedVersions"] == {} and sorted(copied["successfulVersions"]) == [present], (
        f"the copy of only the present version answered {copied!r}")
    copy_revision = copied["successfulVersions"][present]["revision"]
    assert copied["successfulVersions"][present]["status"] == "Published", (
        f"copied version status was {copied['successfulVersions'][present]['status']!r}")

    _until(ctx, sqs, url, sink, lambda s: _occurrences(s, target, package),
           "the destination event of the corrected copy")
    quiet_until = time.monotonic() + QUIET_S
    while time.monotonic() < quiet_until:
        _receive(sqs, url, sink, 2)

    landed = list(_occurrences(sink, target, package).values())
    summary = [(e["detail"]["operationType"], e["detail"]["packageVersion"]) for e in landed]
    assert summary == [("Created", present)], (
        f"destination occurrences were {summary!r}; only the corrected copy emits one, the "
        f"refused copy emits none")
    d = landed[0]["detail"]
    assert (d["domainName"], d["domainOwner"], d["repositoryAdministrator"], d["packageFormat"],
            d["packageNamespace"], d["packageVersionState"]) == (
        domain, ctx.account, ctx.account, "generic", namespace, "Published"), (
        f"destination event named format {d['packageFormat']!r}, namespace "
        f"{d['packageNamespace']!r}, state {d['packageVersionState']!r}")
    assert d["packageVersionRevision"] == copy_revision, (
        "the destination event's revision differs from the revision CopyPackageVersions reported")
    want_arn = target_arn.replace(":repository/", ":package/", 1) + f"/generic/{namespace}/{package}"
    assert landed[0]["resources"] == [want_arn], (
        f"destination event resources were {len(landed[0]['resources'])} entries, not the "
        f"destination package ARN")

    listed = [v["version"] for v in ca.list_package_versions(
        domain=domain, repository=target, format="generic", namespace=namespace,
        package=package)["versions"]]
    assert listed == [present], f"the destination lists versions {listed!r} after the copy"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
