"""search-channels-single-result-pages-cover-matches-once."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-channels-single-result-pages-cover-matches-once"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is region-pinned: it is not offered in every Region, and a channel lives
# in the Region of the AppInstance that owns it.
_REGION = "us-east-1"
_JOINED = 3


def _remove(undo):
    """Teardown: NotFoundException means already gone; any other error propagates."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return call


def _search_pages(messaging, bearer, values, size):
    """Each page of a MEMBERS INCLUDES search, as ARN lists, following NextToken to its end."""
    fields = [{"Key": "MEMBERS", "Operator": "INCLUDES", "Values": values}]
    pages, token = [], None
    for _ in range(20):
        kwargs = {"ChimeBearer": bearer, "Fields": fields, "MaxResults": size}
        if token:
            kwargs["NextToken"] = token
        resp = messaging.search_channels(**kwargs)
        pages.append([c["ChannelArn"] for c in resp["Channels"]])
        token = resp.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"SearchChannels kept issuing tokens for 20 pages: {pages!r}")


def _settle(read, ok, what, budget_s=90.0):
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}; last result {got!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """SearchChannels paged one result at a time follows NextToken to a last page without one,
    returning every channel the searched member belongs to exactly once and none it is not in.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-srchpg-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_remove(lambda: identity.delete_app_instance(AppInstanceArn=instance)))

    def user(label):
        arn = identity.create_app_instance_user(
            AppInstanceArn=instance,
            AppInstanceUserId=ctx.unique_name(f"sim2real-{label}-"),
            Name=label,
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_remove(lambda: identity.delete_app_instance_user(AppInstanceUserArn=arn)))
        return arn

    searcher, outsider = user("searcher"), user("outsider")

    def channel(name, creator):
        arn = messaging.create_channel(
            AppInstanceArn=instance, Name=name, Mode="UNRESTRICTED", Privacy="PRIVATE",
            ChimeBearer=creator, ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ChannelArn"]
        ctx.on_cleanup(_remove(lambda: messaging.delete_channel(ChannelArn=arn, ChimeBearer=creator)))
        return arn

    joined = [channel(f"joined-{i}", searcher) for i in range(_JOINED)]
    elsewhere = channel("outsider-only", outsider)

    whole = _settle(
        lambda: _search_pages(messaging, searcher, [searcher], 50),
        lambda pages: sorted(a for p in pages for a in p) == sorted(joined),
        f"a 50-per-page search never returned exactly the {_JOINED} channels the member is in",
    )
    assert len(whole) == 1, f"{_JOINED} matches at 50 per page came back over {len(whole)} pages: {whole!r}"

    pages = _search_pages(messaging, searcher, [searcher], 1)
    assert all(len(p) <= 1 for p in pages), f"MaxResults=1 pages held more than one channel: {pages!r}"
    flat = [a for p in pages for a in p]
    assert len(flat) == len(set(flat)), f"a channel was returned on more than one page: {pages!r}"
    assert sorted(flat) == sorted(joined), (
        f"the one-per-page search returned {flat!r}, expected exactly the joined channels {joined!r}"
    )
    assert elsewhere not in flat, "a channel the searched member never joined was returned"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
