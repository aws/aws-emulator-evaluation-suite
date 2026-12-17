"""pull-request-events-unlisted-type-filter-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'pull-request-events-unlisted-type-filter-rejected'
GROUP = 'pull-request-events'
SERVICES = ['codecommit']


def _refusal(fn) -> tuple[str, int, str]:
    """(code, HTTP status, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err["Code"], status, err.get("Message", "")
    raise AssertionError(f"expected the event filter to be refused, but it answered: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _events(cc, pr_id: str, event_type: str) -> list[dict]:
    """Every event of ``event_type`` on the pull request, across pages."""
    out: list[dict] = []
    kwargs = {"pullRequestId": pr_id, "pullRequestEventType": event_type}
    for _ in range(20):
        page = cc.describe_pull_request_events(**kwargs)
        out.extend(page["pullRequestEvents"])
        token = page.get("nextToken")
        if not token:
            return out
        kwargs["nextToken"] = token
    raise AssertionError(f"event listing for {event_type} did not end after 20 pages")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DescribePullRequestEvents refuses an event type outside its enum, a case variant included,
    with InvalidPullRequestEventTypeException and no message, while each listed type filters to
    exactly the events of that type on the same pull request.
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-behav-cc-evt-")

    cc.create_repository(repositoryName=repo, repositoryDescription="sim2real event filter",
                         tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo),
                             "RepositoryDoesNotExistException"))

    base = cc.put_file(repositoryName=repo, branchName="trunk", filePath="base.txt",
                       fileContent=b"base line\n", commitMessage="base",
                       name="Event Author", email="author@example.com")["commitId"]
    assert len(base) == 40 and all(c in "0123456789abcdef" for c in base), (
        f"PutFile returned commit id {base!r}, expected 40 lowercase hex characters"
    )
    cc.create_branch(repositoryName=repo, branchName="topic", commitId=base)
    head = cc.put_file(repositoryName=repo, branchName="topic", parentCommitId=base,
                       filePath="topic.txt", fileContent=b"topic line\n",
                       commitMessage="topic change", name="Event Author",
                       email="author@example.com")["commitId"]
    assert len(head) == 40 and head != base, f"topic commit id {head!r} is not a new commit id"

    pr = cc.create_pull_request(
        title="event filter review", clientRequestToken=str(uuid.uuid4()),
        targets=[{"repositoryName": repo, "sourceReference": "topic",
                  "destinationReference": "trunk"}],
    )["pullRequest"]
    pr_id = pr["pullRequestId"]
    assert pr_id.isdigit(), f"pull request id {pr_id!r} is not a decimal number"
    cc.update_pull_request_status(pullRequestId=pr_id, pullRequestStatus="CLOSED")

    for bad in ("PULL_REQUEST_REOPENED", "pull_request_created"):
        code, status, msg = _refusal(lambda bad=bad: cc.describe_pull_request_events(
            pullRequestId=pr_id, pullRequestEventType=bad))
        assert (code, status) == ("InvalidPullRequestEventTypeException", 400), (
            f"event type {bad!r} was refused with {code!r} and HTTP {status}, expected "
            "InvalidPullRequestEventTypeException and HTTP 400"
        )
        assert msg == "", f"event type {bad!r} was refused with message {msg!r}, expected none"

    created = _events(cc, pr_id, "PULL_REQUEST_CREATED")
    assert [e["pullRequestEventType"] for e in created] == ["PULL_REQUEST_CREATED"], (
        f"the PULL_REQUEST_CREATED filter returned {created!r}, expected the one creation event"
    )
    meta = created[0]["pullRequestCreatedEventMetadata"]
    assert (meta["repositoryName"], meta["sourceCommitId"], meta["destinationCommitId"]) == (
        repo, head, base), f"the creation event names {meta!r}, expected the topic and trunk heads"
    assert created[0]["pullRequestId"] == pr_id, (
        f"the creation event names pull request {created[0]['pullRequestId']!r}, not {pr_id!r}"
    )

    changed = _events(cc, pr_id, "PULL_REQUEST_STATUS_CHANGED")
    statuses = [e["pullRequestStatusChangedEventMetadata"]["pullRequestStatus"] for e in changed]
    assert statuses == ["CLOSED"], (
        f"the PULL_REQUEST_STATUS_CHANGED filter returned statuses {statuses!r}, expected ['CLOSED']"
    )
    assert all(e["pullRequestEventType"] == "PULL_REQUEST_STATUS_CHANGED" for e in changed), (
        f"the status filter let through other event types: {changed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
