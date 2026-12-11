import unittest

from ldap_paging_validator.errors import AuthStateError, StaleResponseError
from ldap_paging_validator.factory import ALICE_PRINCIPAL, BOB_PRINCIPAL, build_environment, user_query
from ldap_paging_validator.models import AuthStage, ResourceLimits


class SaslAndPendingGenerationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.env = build_environment(ResourceLimits(), entry_count=12, cookie_secret=b"auth")
        self.coord = self.env.coordinator
        self.query = user_query(page_size=4)

    def test_search_is_blocked_through_staged_sasl(self) -> None:
        conn = self.coord.auth.open_connection("replica-a")
        sasl = self.coord.auth.begin_sasl(conn, ALICE_PRINCIPAL, mechanism="SCRAM-SHA-256")
        self.assertIs(sasl.stage, AuthStage.SASL_IN_PROGRESS)

        with self.assertRaises(AuthStateError):
            self.coord.start_search(sasl, self.query)

        self.coord.auth.continue_sasl(sasl.bind_id, "client-response-1")
        with self.assertRaises(AuthStateError):
            self.coord.start_search(sasl, self.query)

        alice = self.coord.auth.complete_sasl(sasl.bind_id)
        self.assertIs(alice.stage, AuthStage.BOUND)
        outcome = self.coord.start_search(alice, self.query)
        self.assertEqual(len(outcome.result.entries), 4)

    def test_delayed_response_from_previous_bind_is_not_delivered(self) -> None:
        conn = self.coord.auth.open_connection("replica-a")
        old_session = self.coord.auth.simple_bind(conn, ALICE_PRINCIPAL)
        self.coord.pending.register(
            "request-old",
            conn,
            old_session,
            query_fingerprint=self.query.fingerprint,
            snapshot_id="snapshot-old",
            payload={"identity": ALICE_PRINCIPAL},
        )

        new_session = self.coord.auth.simple_bind(conn, ALICE_PRINCIPAL)
        self.assertNotEqual(old_session.bind_id, new_session.bind_id)
        with self.assertRaises(StaleResponseError):
            self.coord.pending.deliver("request-old", new_session)
        self.assertEqual(self.coord.pending.rejected_stale, 1)

        self.coord.pending.register(
            "request-new",
            conn,
            new_session,
            query_fingerprint=self.query.fingerprint,
            snapshot_id="snapshot-new",
            payload={"ok": True},
        )
        self.assertEqual(self.coord.pending.deliver("request-new", new_session), {"ok": True})
        self.assertEqual(self.coord.pending.delivered, 1)

    def test_delayed_response_from_another_connection_is_rejected(self) -> None:
        old_conn = self.coord.auth.open_connection("replica-a")
        old_session = self.coord.auth.simple_bind(old_conn, ALICE_PRINCIPAL)
        self.coord.pending.register(
            "request-conn",
            old_conn,
            old_session,
            query_fingerprint=self.query.fingerprint,
            snapshot_id="s",
            payload="stale",
        )
        new_conn = self.coord.auth.open_connection("replica-b")
        new_session = self.coord.auth.simple_bind(new_conn, BOB_PRINCIPAL)

        with self.assertRaises(StaleResponseError):
            self.coord.pending.deliver("request-conn", new_session)

    def test_closed_connection_cannot_serve_search(self) -> None:
        conn = self.coord.auth.open_connection("replica-a")
        session = self.coord.auth.simple_bind(conn, ALICE_PRINCIPAL)
        self.coord.auth.close_connection(conn.connection_id)
        with self.assertRaises(AuthStateError):
            self.coord.start_search(session, self.query)


if __name__ == "__main__":
    unittest.main()
