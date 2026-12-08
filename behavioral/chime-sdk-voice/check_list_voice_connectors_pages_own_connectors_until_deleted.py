"""list-voice-connectors-pages-own-connectors-until-deleted."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-voice-connectors-pages-own-connectors-until-deleted"
GROUP = "voice-connectors"
SERVICES = ["chime-sdk-voice"]

_ID = re.compile(r"^([a-z0-9]{21,22}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$")


def _gone_ok(undo):
    """Run ``undo``; a NotFoundException means the connector is already gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return run_undo


def _listing(voice) -> tuple[dict, dict, int]:
    """Every connector ListVoiceConnectors returns one per page, keyed by id; the page each id
    came on; and the page count."""
    seen: dict = {}
    page_of: dict = {}
    pages = 0
    token = None
    while True:
        kwargs = {"MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = voice.list_voice_connectors(**kwargs)
        pages += 1
        batch = page["VoiceConnectors"]
        assert len(batch) <= 1, f"MaxResults=1 returned a page of {len(batch)} connectors"
        for vc in batch:
            assert vc["VoiceConnectorId"] not in seen, (
                f"a connector id was listed on two pages; page {pages} repeated it"
            )
            seen[vc["VoiceConnectorId"]] = vc
            page_of[vc["VoiceConnectorId"]] = pages
        token = page.get("NextToken")
        if not token:
            return seen, page_of, pages
        assert pages < 40, "ListVoiceConnectors kept returning NextToken after 40 pages"


def _listing_until(voice, ready, what: str, budget_s: float) -> tuple[dict, dict, int]:
    """Re-list until ``ready(listing)`` holds; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        seen, page_of, pages = _listing(voice)
        if ready(seen):
            return seen, page_of, pages
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached after {budget_s:.0f}s; listed {len(seen)} connector(s)")
        time.sleep(2)


def _get_until(voice, vc_id: str, budget_s: float) -> dict:
    """GetVoiceConnector, re-read while a just-created connector still answers NotFoundException."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return voice.get_voice_connector(VoiceConnectorId=vc_id)["VoiceConnector"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException" or time.monotonic() > deadline:
                raise
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListVoiceConnectors pages the caller's connectors one per page with their settings, and a
    deleted connector leaves the listing while its sibling stays, unchanged.
    """
    voice = ctx.client("chime-sdk-voice")
    left = ctx.time_left()
    budget = max(30.0, min(180.0, (left if left is not None else 600.0) / 4))

    made = []
    for label in ("east", "west"):
        name = ctx.unique_name(f"listed-{label}-")
        vc = voice.create_voice_connector(
            Name=name, AwsRegion=ctx.region, RequireEncryption=True,
            Tags=[{"Key": "purpose", "Value": CHECK}],
        )["VoiceConnector"]
        vc_id = vc["VoiceConnectorId"]
        ctx.on_cleanup(_gone_ok(lambda i=vc_id: voice.delete_voice_connector(VoiceConnectorId=i)))
        assert _ID.match(vc_id), f"CreateVoiceConnector returned an id of unexpected shape: {vc_id!r}"
        arn_shape = rf"arn:aws[a-z-]*:chime:{re.escape(ctx.region)}:{ctx.account}:vc/{re.escape(vc_id)}"
        assert re.fullmatch(arn_shape, vc["VoiceConnectorArn"]), (
            f"connector ARN {vc['VoiceConnectorArn']!r} is not the vc/<id> ARN in this account and Region"
        )
        assert vc["Name"] == name, f"created connector is named {vc['Name']!r}, expected {name!r}"
        made.append((vc_id, name))

    ids = [i for i, _ in made]
    seen, page_of, pages = _listing_until(
        voice, lambda s: all(i in s for i in ids), "both new connectors listed", budget
    )
    assert pages >= 2, f"MaxResults=1 listed both new connectors in {pages} page(s)"
    assert page_of[ids[0]] != page_of[ids[1]], "both new connectors came back on the same page"

    for vc_id, name in made:
        listed = seen[vc_id]
        got = _get_until(voice, vc_id, budget)
        assert listed["Name"] == name, f"listed name {listed['Name']!r}, expected {name!r}"
        assert listed["RequireEncryption"] is True, (
            f"listed RequireEncryption {listed.get('RequireEncryption')!r}, expected True"
        )
        assert listed["AwsRegion"] == ctx.region, (
            f"listed AwsRegion {listed.get('AwsRegion')!r}, expected {ctx.region!r}"
        )
        for member in ("VoiceConnectorArn", "OutboundHostName", "NetworkType"):
            assert listed.get(member) == got.get(member), (
                f"listed {member} {listed.get(member)!r} differs from GetVoiceConnector's {got.get(member)!r}"
            )

    doomed, kept = made
    voice.delete_voice_connector(VoiceConnectorId=doomed[0])
    after, _, _ = _listing_until(
        voice, lambda s: doomed[0] not in s, "the deleted connector leaving the listing", budget
    )
    assert kept[0] in after, "the connector that was not deleted dropped out of ListVoiceConnectors"
    assert after[kept[0]]["Name"] == kept[1], (
        f"the surviving connector is now listed as {after[kept[0]]['Name']!r}, expected {kept[1]!r}"
    )

    try:
        voice.get_voice_connector(VoiceConnectorId=doomed[0])
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), err.get("Message"))
    else:
        raise AssertionError("GetVoiceConnector still returned the deleted connector")
    code, message = got
    assert code == "NotFoundException", f"reading the deleted connector answered code {code!r}"
    head, tail = "Could not find VoiceConnector with Id '", "'"
    assert message.startswith(head) and message.endswith(tail), (
        f"reading the deleted connector answered {message.replace(doomed[0], '<id>')!r}, expected {head!r}<id>{tail!r}"
    )
    assert message[len(head):-len(tail)] == doomed[0], "the NotFoundException message does not name the deleted connector's id"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
