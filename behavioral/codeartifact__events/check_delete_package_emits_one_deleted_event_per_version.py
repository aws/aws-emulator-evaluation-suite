"""delete-package-emits-one-deleted-event-per-version."""

from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-package-emits-one-deleted-event-per-version"
GROUP = "event-propagation"
SERVICES = ["codeartifact", "events"]

STATE_CHANGE = "CodeArtifact Package Version State Change"
VERSIONS = ("1.0.0", "1.1.0", "2.0.0")
ARRIVAL_CAP_S = 180.0
# Extra copies of an occurrence would carry their own eventDeduplicationId; listen this long for one.
SETTLE_S = 12.0


def _deadline_s(ctx, want: float) -> float:
    """``want`` seconds, shortened so a wait ends before the runner's own budget does."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(2.0, min(want, left - 10.0))


def _undo(fn, *gone_codes: str):
    """Cleanup that runs ``fn`` and treats only the given not-found codes as already deleted."""

    def go() -> None:
        try:
            fn()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _delete_domain(ca, domain: str) -> None:
    """Delete the domain, waiting out the short window in which it still counts a deleted repository."""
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


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _pull(sqs, url: str, into: list, wait_s: int) -> None:
    """One receive; every event body lands in ``into`` and its message is acknowledged."""
    reply = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=wait_s)
    for message in reply.get("Messages", []):
        into.append(json.loads(message["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=message["ReceiptHandle"])


def _wait_for(ctx, sqs, url: str, into: list, done, *, what: str) -> None:
    """Receive until ``done(into)`` holds; fail naming what never arrived."""
    stop = time.monotonic() + _deadline_s(ctx, ARRIVAL_CAP_S)
    while not done(into):
        remaining = stop - time.monotonic()
        if remaining <= 0:
            got = sorted({(e["detail"].get("packageName"), e["detail"].get("packageVersion"),
                           e["detail"].get("operationType")) for e in into})
            raise AssertionError(f"{what} did not arrive in {ARRIVAL_CAP_S}s; queue delivered {got!r}")
        _pull(sqs, url, into, max(1, min(10, int(remaining))))


def _distinct(into: list, package: str, op: str) -> dict:
    """version -> set of eventDeduplicationId for ``package`` events of operation ``op``."""
    out: dict = {}
    for event in into:
        d = event["detail"]
        if d["packageName"] == package and d["operationType"] == op:
            out.setdefault(d["packageVersion"], set()).add(d["eventDeduplicationId"])
    return out


def _put(ca, domain: str, repo: str, namespace: str, package: str, version: str) -> dict:
    """Publish one generic version whose single asset names the version."""
    data = f"{package} {version} payload\n".encode()
    return ca.publish_package_version(
        domain=domain, repository=repo, format="generic", namespace=namespace, package=package,
        packageVersion=version, assetContent=data, assetName=f"{package}-{version}.txt",
        assetSHA256=hashlib.sha256(data).hexdigest())


def _prove_rule_matches(ctx, ca, sqs, url: str, domain: str, repo: str, into: list) -> None:
    """Publish throwaway versions until one's event comes through, so the rule is in effect."""
    for n in range(6):
        _put(ca, domain, repo, "sim2real-warm", "warmup", f"0.0.{n}")
        stop = time.monotonic() + _deadline_s(ctx, 25.0)
        while time.monotonic() < stop:
            _pull(sqs, url, into, 5)
            if any(e["detail"]["packageName"] == "warmup" for e in into):
                return
    raise AssertionError("no warm-up publish reached the queue through the rule in 6 attempts")


@tags("axis:happy-path", "cap:c2", "concern:eventing", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DeletePackage on a package with three versions delivers one Deleted state change event per
    version, each naming the package; repeating the delete on the gone package emits nothing more.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/monitoring-events.html
    """
    ca = ctx.client("codeartifact")
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    marker = [{"key": "sim2real", "value": CHECK}]

    domain = ctx.unique_name("sim2real-xsvc-dpe-").lower()
    ca.create_domain(domain=domain, tags=marker)
    ctx.on_cleanup(lambda: _delete_domain(ca, domain))
    repo = ctx.unique_name("sim2real-xsvc-dpr-")
    repo_arn = ca.create_repository(domain=domain, repository=repo, tags=marker)["repository"]["arn"]
    ctx.on_cleanup(_undo(lambda: ca.delete_repository(domain=domain, repository=repo),
                         "ResourceNotFoundException"))

    rule = ctx.unique_name("sim2real-xsvc-dprule-")
    rule_arn = events.put_rule(
        Name=rule,
        EventPattern=json.dumps({"source": ["aws.codeartifact"], "detail-type": [STATE_CHANGE],
                                 "detail": {"domainName": [domain], "repositoryName": [repo]}}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_undo(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-dpq-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}]})})
    events.put_targets(Rule=rule, Targets=[{"Id": "deletions", "Arn": queue_arn}])
    ctx.on_cleanup(_undo(lambda: events.remove_targets(Rule=rule, Ids=["deletions"]),
                         "ResourceNotFoundException"))

    seen: list = []
    _prove_rule_matches(ctx, ca, sqs, url, domain, repo, seen)

    namespace, package = "sim2real-team", "bundle"
    for version in VERSIONS:
        answer = _put(ca, domain, repo, namespace, package, version)
        assert answer["status"] == "Published", f"publishing {version} answered {answer['status']!r}"
    _wait_for(ctx, sqs, url, seen, lambda s: set(_distinct(s, package, "Created")) == set(VERSIONS),
              what="a Created event for every published version")

    removed = ca.delete_package(domain=domain, repository=repo, format="generic",
                                namespace=namespace, package=package)["deletedPackage"]
    assert (removed["format"], removed["namespace"], removed["package"]) == (
        "generic", namespace, package), f"deletedPackage was {removed!r}"

    _wait_for(ctx, sqs, url, seen, lambda s: set(_distinct(s, package, "Deleted")) >= set(VERSIONS),
              what="a Deleted event for every version of the deleted package")

    again = ca.delete_package(domain=domain, repository=repo, format="generic",
                              namespace=namespace, package=package)
    assert "deletedPackage" not in again, f"a repeat DeletePackage answered {again!r}"

    settle_until = time.monotonic() + SETTLE_S
    while time.monotonic() < settle_until:
        _pull(sqs, url, seen, 2)

    gone = _distinct(seen, package, "Deleted")
    per_version = {v: len(ids) for v, ids in gone.items()}
    assert per_version == {v: 1 for v in VERSIONS}, (
        f"distinct Deleted occurrences per version were {per_version!r}; DeletePackage publishes "
        f"exactly one per version and a repeat delete of the gone package publishes none")
    updated = _distinct(seen, package, "Updated")
    assert updated == {}, f"DeletePackage also produced Updated events for {sorted(updated)!r}"

    package_arn = (repo_arn.replace(":repository/", ":package/", 1)
                   + f"/generic/{namespace}/{package}")
    first_seq = {}
    for e in seen:
        d = e["detail"]
        if d["packageName"] == package and d["operationType"] == "Created":
            first_seq[d["packageVersion"]] = d["sequenceNumber"]
    latest_created = max(first_seq.values())
    for e in seen:
        d = e["detail"]
        if d["packageName"] != package or d["operationType"] != "Deleted":
            continue
        assert e["resources"] == [package_arn], f"Deleted event resources were {e['resources']!r}"
        assert (e["source"], e["detail-type"], e["account"], e["region"]) == (
            "aws.codeartifact", STATE_CHANGE, ctx.account, ctx.region), (
            f"Deleted event envelope was {(e['source'], e['detail-type'], e['region'])!r}")
        assert (d["domainName"], d["domainOwner"], d["repositoryName"], d["repositoryAdministrator"],
                d["packageFormat"], d["packageNamespace"]) == (
            domain, ctx.account, repo, ctx.account, "generic", namespace), (
            f"Deleted event for {d['packageVersion']!r} named repository {d['repositoryName']!r}, "
            f"format {d['packageFormat']!r}, namespace {d['packageNamespace']!r}")
        assert d["sequenceNumber"] > latest_created, (
            f"Deleted event for {d['packageVersion']!r} carries sequence {d['sequenceNumber']!r}, "
            f"not above the last Created sequence {latest_created!r}")

    listed = _refusal(lambda: ca.list_package_versions(
        domain=domain, repository=repo, format="generic", namespace=namespace, package=package))
    assert listed == (
        "ResourceNotFoundException",
        f"The generic package '{package}' with namespace '{namespace}' does not exist in "
        f"repository '{repo}'."), f"listing the deleted package's versions answered {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
