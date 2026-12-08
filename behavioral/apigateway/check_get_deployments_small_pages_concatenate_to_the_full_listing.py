"""get-deployments-small-pages-concatenate-to-the-full-listing."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-deployments-small-pages-concatenate-to-the-full-listing"
GROUP = "deployments"
SERVICES = ["apigateway"]

_SNAPSHOTS = 5
_PAGE = 2


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(ag, api_id: str, page: int) -> list[list[str]]:
    """Every page of deployment ids GetDeployments hands out at ``page`` items per request."""
    pages: list[list[str]] = []
    position = None
    for _ in range(20):
        kwargs = {"restApiId": api_id, "limit": page}
        if position is not None:
            kwargs["position"] = position
        answer = ag.get_deployments(**kwargs)
        pages.append([d["id"] for d in answer.get("items", [])])
        position = answer.get("position")
        if not position:
            return pages
    raise AssertionError(f"GetDeployments at limit={page} still handed out a position after 20 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetDeployments read two at a time yields pages of at most two whose concatenation is the
    one-request listing of the same API, with no deployment twice and no position on the last page.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_GetDeployments.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-apigw-pages-"),
        description="sim2real deployment paging",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )

    created = []
    for n in range(_SNAPSHOTS):
        dep = ag.create_deployment(restApiId=api_id, description=f"snapshot {n}")
        created.append(dep["id"])
    assert len(set(created)) == _SNAPSHOTS, f"CreateDeployment minted ids {created!r}, not {_SNAPSHOTS} distinct"

    whole = [d["id"] for d in ag.get_deployments(restApiId=api_id, limit=500).get("items", [])]
    assert sorted(whole) == sorted(created), (
        f"the one-request listing holds {len(whole)} id(s), {len(set(whole) & set(created))} of the "
        f"{_SNAPSHOTS} created; expected exactly the created ones"
    )

    pages = _walk(ag, api_id, _PAGE)
    sizes = [len(p) for p in pages]
    full, rest = divmod(_SNAPSHOTS, _PAGE)
    expected_sizes = [_PAGE] * full + ([rest] if rest else [])
    assert sizes == expected_sizes, (
        f"{_SNAPSHOTS} deployments read at limit={_PAGE} came in pages of sizes {sizes!r}, expected "
        f"{expected_sizes!r}: full pages until the last, which is non-empty and carries no position"
    )
    joined = [i for p in pages for i in p]
    assert len(joined) == len(set(joined)), f"a deployment was handed out twice across pages of sizes {sizes!r}"
    assert sorted(joined) == sorted(whole), (
        f"pages of sizes {sizes!r} hold {len(set(joined) & set(whole))} of the {len(whole)} listed "
        f"deployments and {len(set(joined) - set(whole))} not in the listing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
