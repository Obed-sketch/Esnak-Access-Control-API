"""Test suite for the Esnak Access Control Models API.

Run from the project root:  python -m unittest discover -s tests -v

Every model gets ALLOW and DENY cases, including the edge cases that
matter in an audit: missing compartments, certifier-as-executor,
history-dependent Chinese Wall decisions, and take/grant chains.
"""

import unittest

from esnak_access_control import bell_lapadula, biba
from esnak_access_control.brewer_nash import ChineseWall
from esnak_access_control.clark_wilson import ClarkWilsonSystem
from esnak_access_control.models import (IntegrityLevel, Object,
                                         SecurityLevel, Subject)
from esnak_access_control.take_grant import TakeGrantGraph

S = SecurityLevel
I = IntegrityLevel


class TestBellLaPadula(unittest.TestCase):
    def setUp(self):
        self.secret_user = Subject("secret-user", S.SECRET, {"NUC"})
        self.conf_user = Subject("conf-user", S.CONFIDENTIAL, set())
        self.secret_doc = Object("doc-secret", S.SECRET, {"NUC"})
        self.conf_doc = Object("doc-conf", S.CONFIDENTIAL, set())
        self.plain_doc = Object("doc-plain", S.UNCLASSIFIED, set())

    def test_read_at_own_level_allowed(self):
        self.assertTrue(bell_lapadula.check_read(
            self.secret_user, self.secret_doc).allowed)

    def test_read_down_allowed(self):
        self.assertTrue(bell_lapadula.check_read(
            self.secret_user, self.plain_doc).allowed)

    def test_read_up_denied(self):
        d = bell_lapadula.check_read(self.conf_user, self.secret_doc)
        self.assertFalse(d.allowed)
        self.assertIn("no read up", d.reason)

    def test_read_denied_without_compartment(self):
        # Right level, wrong compartments: need-to-know must still deny.
        user = Subject("no-nuc", S.TOP_SECRET, set())
        d = bell_lapadula.check_read(user, self.secret_doc)
        self.assertFalse(d.allowed)
        self.assertIn("need-to-know", d.reason)

    def test_write_up_allowed(self):
        self.assertTrue(bell_lapadula.check_write(
            self.conf_user, self.secret_doc.__class__(
                "doc-secret-open", S.SECRET, set())).allowed)

    def test_write_down_denied(self):
        d = bell_lapadula.check_write(self.secret_user, self.conf_doc)
        self.assertFalse(d.allowed)
        self.assertIn("no write down", d.reason)

    def test_strong_star_equal_level_allowed(self):
        self.assertTrue(bell_lapadula.check_write(
            self.secret_user, self.secret_doc, strong_star=True).allowed)

    def test_strong_star_write_up_denied(self):
        top_doc = Object("doc-ts", S.TOP_SECRET, {"NUC"})
        d = bell_lapadula.check_write(self.secret_user, top_doc,
                                      strong_star=True)
        self.assertFalse(d.allowed)
        self.assertIn("Strong *-Property", d.reason)

    def test_unknown_action_denied(self):
        d = bell_lapadula.check_access(self.secret_user, self.secret_doc,
                                       "delete")
        self.assertFalse(d.allowed)


class TestBiba(unittest.TestCase):
    def setUp(self):
        self.trusted = Subject("trusted", integrity=I.HIGH)
        self.untrusted = Subject("untrusted", integrity=I.UNTRUSTED)
        self.clean = Object("clean-data", integrity=I.HIGH)
        self.dirty = Object("dirty-data", integrity=I.UNTRUSTED)

    def test_read_down_denied(self):
        d = biba.check_read(self.trusted, self.dirty)
        self.assertFalse(d.allowed)
        self.assertIn("no read down", d.reason)

    def test_read_up_allowed(self):
        self.assertTrue(biba.check_read(self.untrusted, self.clean).allowed)

    def test_write_up_denied(self):
        d = biba.check_write(self.untrusted, self.clean)
        self.assertFalse(d.allowed)
        self.assertIn("no write up", d.reason)

    def test_write_down_allowed(self):
        self.assertTrue(biba.check_write(self.trusted, self.dirty).allowed)


class TestClarkWilson(unittest.TestCase):
    def setUp(self):
        self.cw = ClarkWilsonSystem()
        self.cw.add_user("teller")
        self.cw.add_user("auditor")
        self.cw.add_cdi("ledger")
        self.cw.add_udi("paper-slip")
        self.cw.certify_tp("post-tx", certifier="auditor")
        self.cw.authorise("teller", "post-tx", "ledger")

    def test_authorised_triple_allowed(self):
        self.assertTrue(self.cw.execute("teller", "post-tx", "ledger").allowed)

    def test_unknown_user_denied(self):
        d = self.cw.execute("stranger", "post-tx", "ledger")
        self.assertFalse(d.allowed)
        self.assertIn("E3", d.reason)

    def test_uncertified_tp_denied(self):
        d = self.cw.execute("teller", "rogue-script", "ledger")
        self.assertFalse(d.allowed)
        self.assertIn("C2", d.reason)

    def test_missing_triple_denied(self):
        self.cw.certify_tp("close-books", certifier="auditor")
        d = self.cw.execute("teller", "close-books", "ledger")
        self.assertFalse(d.allowed)
        self.assertIn("E2", d.reason)

    def test_certifier_cannot_execute_own_tp(self):
        self.cw.authorise("auditor", "post-tx", "ledger")
        d = self.cw.execute("auditor", "post-tx", "ledger")
        self.assertFalse(d.allowed)
        self.assertIn("separation of duties", d.reason)

    def test_direct_edit_denied(self):
        d = self.cw.direct_edit("teller", "ledger")
        self.assertFalse(d.allowed)
        self.assertIn("E1", d.reason)

    def test_tp_on_udi_denied_until_converted(self):
        d = self.cw.execute("teller", "post-tx", "paper-slip")
        self.assertFalse(d.allowed)
        self.assertIn("UDI", d.reason)

    def test_convert_udi_then_execute(self):
        self.assertTrue(self.cw.convert_udi(
            "teller", "post-tx", "paper-slip").allowed)
        self.cw.authorise("teller", "post-tx", "paper-slip")
        self.assertTrue(self.cw.execute(
            "teller", "post-tx", "paper-slip").allowed)

    def test_ivp_states(self):
        self.assertFalse(self.cw.verify_integrity("ledger").allowed)
        self.cw.record_ivp("ledger", passed=False)
        self.assertFalse(self.cw.verify_integrity("ledger").allowed)
        self.cw.record_ivp("ledger", passed=True)
        self.assertTrue(self.cw.verify_integrity("ledger").allowed)


class TestBrewerNash(unittest.TestCase):
    def setUp(self):
        self.wall = ChineseWall(
            dataset_company={"a-files": "Bank A", "b-files": "Bank B",
                             "x-files": "Airline X", "stats": "Stats Co"},
            coi_classes={"Banking": {"Bank A", "Bank B"},
                         "Airlines": {"Airline X", "Airline Y"}},
            sanitized={"stats"},
        )

    def test_first_read_allowed(self):
        self.assertTrue(self.wall.check_read("ama", "a-files").allowed)

    def test_competitor_read_denied_after_first(self):
        self.wall.check_read("ama", "a-files")
        d = self.wall.check_read("ama", "b-files")
        self.assertFalse(d.allowed)
        self.assertIn("Chinese Wall", d.reason)

    def test_other_class_read_allowed(self):
        self.wall.check_read("ama", "a-files")
        self.assertTrue(self.wall.check_read("ama", "x-files").allowed)

    def test_sanitized_always_allowed(self):
        self.wall.check_read("ama", "a-files")
        self.assertTrue(self.wall.check_read("ama", "stats").allowed)
        # Sanitized reads do not lift the wall against the competitor.
        self.assertFalse(self.wall.check_read("ama", "b-files").allowed)

    def test_fresh_subject_unaffected_by_others_history(self):
        self.wall.check_read("ama", "a-files")
        self.assertTrue(self.wall.check_read("yaw", "b-files").allowed)

    def test_write_denied_while_holding_foreign_data(self):
        self.wall.check_read("ama", "a-files")
        d = self.wall.check_write("ama", "x-files")
        self.assertFalse(d.allowed)
        self.assertIn("*-Property", d.reason)

    def test_write_allowed_with_single_company_history(self):
        self.wall.check_read("ama", "a-files")
        self.assertTrue(self.wall.check_write("ama", "a-files").allowed)

    def test_unregistered_dataset_denied(self):
        self.assertFalse(self.wall.check_read("ama", "mystery").allowed)


class TestTakeGrant(unittest.TestCase):
    def setUp(self):
        self.g = TakeGrantGraph()
        self.g.add_edge("lead", "repo", ["r", "w"])
        self.g.add_edge("lead", "contractor", ["g"])
        self.g.add_edge("temp", "contractor", ["t"])
        self.g.add_edge("temp", "forum", ["w"])

    def test_direct_right_is_shareable(self):
        d = self.g.can_share("r", "lead", "repo")
        self.assertTrue(d.allowed)

    def test_grant_rule_propagates(self):
        self.assertTrue(self.g.can_share("r", "contractor", "repo").allowed)

    def test_take_after_grant_propagates(self):
        self.assertTrue(self.g.can_share("r", "temp", "repo").allowed)

    def test_no_path_is_safe(self):
        d = self.g.can_share("r", "forum", "repo")
        self.assertFalse(d.allowed)
        self.assertIn("SAFE", d.reason)

    def test_unknown_right_denied(self):
        self.assertFalse(self.g.can_share("x", "lead", "repo").allowed)

    def test_unknown_node_denied(self):
        self.assertFalse(self.g.can_share("r", "ghost", "repo").allowed)


if __name__ == "__main__":
    unittest.main()
