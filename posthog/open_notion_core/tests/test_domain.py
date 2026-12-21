import pytest

from posthog.open_notion_core.shared_domain_helpers import evaluate_rebac_graph, is_valid_luhn


def decide(relation: str, operation: str = "check_permission", other: str = "t:bob") -> dict:
    result, digest = evaluate_rebac_graph(
        tenant_id="t",
        subject="t:bob",
        resource="t:report",
        relation=relation,
        operation=operation,
        tuples=[
            {"object": "t:report", "relation": "parent", "subject": "t:folder"},
            {"object": "t:folder", "relation": "reader", "subject": other},
            {"object": "t:report", "relation": "owner", "subject": "t:bob"},
            {"object": "t:report", "relation": "blocked", "subject": "t:bob"},
            {"object": "t:report", "relation": "safe", "subject": "t:bob"},
        ],
        rewrites={
            "read": {"type": "arrow", "tupleset": "parent", "computed": "reader"},
            "edit": {"type": "intersection", "relations": ["read", "owner"]},
            "can_view": {"type": "union", "relations": ["unknown", "edit"]},
            "safe": {"type": "exclusion", "base": "read", "exclude": "blocked"},
            "unblocked": {"type": "exclusion", "base": "read", "exclude": "unknown"},
            "loop": {"type": "union", "relations": ["loop"]},
        },
    )
    assert result["cloudevent"]["data"]["audit_checksum"] == digest
    return result


@pytest.mark.parametrize(
    ("relation", "allowed"),
    [
        ("read", True),
        ("edit", True),
        ("can_view", True),
        ("safe", False),
        ("unblocked", True),
        ("loop", False),
        ("unknown", False),
        ("parent", False),
    ],
)
def test_relationship_composition(relation: str, allowed: bool) -> None:
    assert decide(relation)["allowed"] is allowed


def test_rebac_scope_and_enumeration() -> None:
    assert decide("owner", "expand_permission_tree")["allowed"]
    assert decide("reader", "lookup_resources")["accessible_resources"] == ["t:folder"]
    for other in ("x:bob", "bob"):
        result = decide("owner", other=other)
        assert result["cross_tenant_violation"] and not result["allowed"]


@pytest.mark.parametrize("operation", ["check_permission", "expand_permission_tree", "lookup_resources"])
@pytest.mark.parametrize(
    "invalid",
    [
        None,
        {"object": "t:report", "subject": "t:bob", "relation": ["blocked"]},
        {"object": "t:report", "subject": "t:bob", "relation": " "},
    ],
)
def test_malformed_edge_invalidates_the_whole_graph(operation: str, invalid: object) -> None:
    result, checksum = evaluate_rebac_graph(
        tenant_id="t",
        subject="t:bob",
        resource="t:report",
        relation="owner",
        operation=operation,
        tuples=[{"object": "t:report", "subject": "t:bob", "relation": "owner"}, invalid],
    )
    assert result["allowed"] is False
    assert result["accessible_resources"] == []
    assert result["permission_tree"] is None
    assert result["cloudevent"]["data"]["allowed"] is False
    assert result["cloudevent"]["data"]["audit_checksum"] == checksum


@pytest.mark.parametrize(
    ("value", "valid"),
    [
        ("4111 1111 1111 1111", True),
        ("4111-1111-1111-1112", False),
        ("1", False),
        ("4111111111111111²", False),
        ("a4111111111111111", False),
    ],
)
def test_luhn_candidate_boundaries(value: str, valid: bool) -> None:
    assert is_valid_luhn(value) is valid
