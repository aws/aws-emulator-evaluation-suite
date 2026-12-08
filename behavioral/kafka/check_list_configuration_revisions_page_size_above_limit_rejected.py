"""list-configuration-revisions-page-size-above-limit-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-configuration-revisions-page-size-above-limit-rejected"
GROUP = "validation"
SERVICES = ["kafka"]

_PAGE_MAX = 100
_REVISIONS = 3
_INVALID_PARAMETERS = "One or more of the parameters are not valid."


def _forget(msk, arn: str) -> None:
    """Delete the configuration; NotFoundException means it is already gone."""
    try:
        msk.delete_configuration(Arn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _revision_numbers(pages) -> list:
    return sorted(r["Revision"] for page in pages for r in page.get("Revisions", []))


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListConfigurationRevisions serves pages of 1 and of 100 over a configuration's revisions and
    refuses a MaxResults of 101 with BadRequestException and no page.
    """
    msk = ctx.client("kafka")
    created = msk.create_configuration(
        Name=ctx.unique_name("sim2real-revpage-"),
        Description="sim2real revision paging",
        ServerProperties=b"auto.create.topics.enable=false\n",
    )
    arn = created["Arn"]
    ctx.on_cleanup(lambda a=arn: _forget(msk, a))
    assert created["LatestRevision"]["Revision"] == 1, f"a new configuration starts at revision {created['LatestRevision']}"
    for n in range(2, _REVISIONS + 1):
        updated = msk.update_configuration(Arn=arn, ServerProperties=f"num.partitions={n}\n".encode())
        assert updated["LatestRevision"]["Revision"] == n, f"update {n - 1} produced revision {updated['LatestRevision']}"

    widest = msk.list_configuration_revisions(Arn=arn, MaxResults=_PAGE_MAX)
    assert _revision_numbers([widest]) == list(range(1, _REVISIONS + 1)), (
        f"MaxResults={_PAGE_MAX} listed revisions {_revision_numbers([widest])}"
    )
    assert not widest.get("NextToken"), f"a page of {_PAGE_MAX} covering {_REVISIONS} revisions handed back a NextToken"

    pages, token = [], None
    for _ in range(_REVISIONS + 2):
        kwargs = {"Arn": arn, "MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = msk.list_configuration_revisions(**kwargs)
        assert len(page.get("Revisions", [])) <= 1, f"MaxResults=1 returned {len(page.get('Revisions', []))} revisions"
        pages.append(page)
        token = page.get("NextToken")
        if not token:
            break
    assert not token, f"paging with MaxResults=1 had not ended after {len(pages)} pages"
    assert _revision_numbers(pages) == list(range(1, _REVISIONS + 1)), (
        f"pages of 1 listed revisions {_revision_numbers(pages)}"
    )

    over = _PAGE_MAX + 1
    try:
        answer = msk.list_configuration_revisions(Arn=arn, MaxResults=over)
    except ClientError as exc:
        error = exc.response.get("Error", {})
        got = (error.get("Code"), error.get("Message"))
        assert got == ("BadRequestException", _INVALID_PARAMETERS), (
            f"MaxResults={over}: expected ('BadRequestException', {_INVALID_PARAMETERS!r}), got {got!r}"
        )
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        assert status == 400, f"MaxResults={over}: expected HTTP 400, got {status}"
        assert "Revisions" not in exc.response, f"MaxResults={over}: the refusal still carried a page"
    else:
        raise AssertionError(f"MaxResults={over} is above 100 but was served: {answer.get('Revisions')!r}")

    again = msk.list_configuration_revisions(Arn=arn, MaxResults=_PAGE_MAX)
    assert _revision_numbers([again]) == list(range(1, _REVISIONS + 1)), (
        f"after the refusal MaxResults={_PAGE_MAX} listed {_revision_numbers([again])}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
