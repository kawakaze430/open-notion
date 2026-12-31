import unittest

from posthog.open_notion_core.features.f09_permissions import consistency_token, permission_request, relationship_update


class TestLivePermissions(unittest.TestCase):
    def test_scopes_are_server_owned(self) -> None:
        request = permission_request("17", "alice", "docs", "read")
        self.assertEqual(request["consistency"], {"fullyConsistent": True})
        self.assertEqual(request["resource"]["objectId"], "17/docs")
        self.assertEqual(request["subject"]["object"]["objectId"], "17/alice")
        for value in ("99/user", "../user", "alice:admin", ""):
            with self.assertRaises(ValueError):
                permission_request("17", value, "docs", "read")

    def test_revocation_and_missing_revision_fail_closed(self) -> None:
        allowed = {"permissionship": "PERMISSIONSHIP_HAS_PERMISSION", "checkedAt": {"token": "r1"}}
        self.assertEqual(consistency_token(allowed), "r1")
        with self.assertRaises(PermissionError):
            consistency_token({**allowed, "permissionship": "PERMISSIONSHIP_NO_PERMISSION"})
        with self.assertRaises(PermissionError):
            consistency_token({**allowed, "checkedAt": {}})

    def test_relationship_updates_use_replay_safe_operations(self) -> None:
        data = {"subject": "alice", "relation": "reader", "resource": "workspace"}
        change = relationship_update("17", {**data, "operation": "grant"})
        self.assertEqual(change["updates"][0]["operation"], "OPERATION_TOUCH")
        revoke = relationship_update("17", {**data, "operation": "revoke"})
        self.assertEqual(revoke["updates"][0]["operation"], "OPERATION_DELETE")
