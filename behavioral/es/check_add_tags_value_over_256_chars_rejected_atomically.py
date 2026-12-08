"""add-tags-value-over-256-chars-rejected-atomically."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-value-over-256-chars-rejected-atomically"
GROUP = "domain-tagging"
SERVICES = ["es"]

_LIMIT = 256


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _paced(fn, attempts: int = 6):
    """``fn()``, waiting out a ThrottlingException with exponential backoff, at most ``attempts``."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 30))
    raise AssertionError("unreachable: the last attempt returns or raises")


def _tag_map(es, arn: str) -> dict[str, str]:
    return {t["Key"]: t["Value"] for t in _paced(lambda: es.list_tags(ARN=arn))["TagList"]}


def _until_tags(es, arn: str, want: dict[str, str], budget_s: float = 60.0) -> dict[str, str]:
    """The domain's tags once every pair in ``want`` reads back; raises when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _tag_map(es, arn)
        if all(seen.get(k) == v for k, v in want.items()):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"tags never read back within {budget_s}s: want keys {sorted(want)!r}, "
                f"value lengths seen {({k: len(v) for k, v in seen.items()})!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """AddTags stores a tag value of 0 and of exactly 256 characters, and refuses a whole request
    holding a 257-character value: no tag of that request is stored, while the same request with
    the value cut to 256 characters stores every tag.
    """
    es = ctx.client("es")
    name = ctx.unique_name("sim2real-tagv-")[:28].rstrip("-")

    created = es.create_elasticsearch_domain(
        DomainName=name,
        ElasticsearchVersion="7.10",
        ElasticsearchClusterConfig={"InstanceType": "t3.small.elasticsearch", "InstanceCount": 1},
        EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
        TagList=[{"Key": "sim2real", "Value": CHECK}],
    )["DomainStatus"]
    ctx.on_cleanup(_teardown(lambda n=name: es.delete_elasticsearch_domain(DomainName=n),
                             "ResourceNotFoundException"))
    arn = created["ARN"]
    arn_shape = rf"^arn:aws[a-z-]*:es:{re.escape(ctx.region)}:{ctx.account}:domain/{re.escape(name)}$"
    assert re.match(arn_shape, arn), f"CreateElasticsearchDomain returned ARN of shape {arn!r}"

    # Both documented bounds are accepted: an empty value and one of exactly 256 characters.
    at_limit = "m" * _LIMIT
    _paced(lambda: es.add_tags(ARN=arn, TagList=[{"Key": "sim2real-empty", "Value": ""},
                                                 {"Key": "sim2real-max", "Value": at_limit}]))
    stored = _until_tags(es, arn, {"sim2real-empty": "", "sim2real-max": at_limit})
    assert len(stored["sim2real-max"]) == _LIMIT, (
        f"a {_LIMIT}-character value read back as {len(stored['sim2real-max'])} characters"
    )

    over = "o" * (_LIMIT + 1)
    batch = [{"Key": "sim2real-pair-ok", "Value": "kept-only-if-whole-request-valid"},
             {"Key": "sim2real-pair-long", "Value": over}]
    got = _refusal(lambda: _paced(lambda: es.add_tags(ARN=arn, TagList=batch)))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'tagList.2.member.value' failed to "
        f"satisfy constraint: Member must have length less than or equal to {_LIMIT}",
    ), f"AddTags with a {_LIMIT + 1}-character value answered {got!r}"

    # A later accepted write orders the read: once its marker reads back, a refused tag that a
    # target applied late would read back too.
    marker = {"sim2real-barrier": "written-after-the-refusal"}
    _paced(lambda: es.add_tags(ARN=arn, TagList=[{"Key": k, "Value": v} for k, v in marker.items()]))
    after_refusal = _until_tags(es, arn, marker)
    leaked = sorted(k for k in after_refusal if k.startswith("sim2real-pair-"))
    assert leaked == [], f"a refused AddTags still stored tag keys {leaked!r}"
    assert after_refusal.get("sim2real-max") == at_limit, (
        f"the refusal disturbed the stored {_LIMIT}-character tag: "
        f"length now {len(after_refusal.get('sim2real-max', ''))}"
    )

    # The identical request with the value cut to the limit is accepted and stores both tags.
    trimmed = [batch[0], {"Key": "sim2real-pair-long", "Value": over[:_LIMIT]}]
    _paced(lambda: es.add_tags(ARN=arn, TagList=trimmed))
    final = _until_tags(es, arn, {t["Key"]: t["Value"] for t in trimmed})
    assert set(final) == {"sim2real", "sim2real-empty", "sim2real-max", "sim2real-barrier",
                          "sim2real-pair-ok", "sim2real-pair-long"}, (
        f"the domain carries tag keys {sorted(final)!r} after the accepted request"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
