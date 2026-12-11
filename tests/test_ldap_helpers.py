import unittest

from ldap_paging_validator.ldapdn import dn_matches_base, normalize_dn
from ldap_paging_validator.ldapfilter import entry_matches, parse_filter
from ldap_paging_validator.models import Entry


class DnAndFilterTest(unittest.TestCase):
    def test_normalize_dn_is_canonical_for_equivalent_text(self) -> None:
        left = normalize_dn("CN=Alice, OU=Users,DC=Example,DC=org")
        right = normalize_dn("cn=Alice,ou=Users,dc=Example,dc=org")
        self.assertEqual(left, right)
        self.assertEqual(left, "cn=Alice,ou=Users,dc=Example,dc=org")

    def test_dn_matches_base(self) -> None:
        self.assertTrue(dn_matches_base("cn=a,ou=users,dc=example,dc=org", "ou=users,dc=example,dc=org"))
        self.assertTrue(dn_matches_base("ou=users,dc=example,dc=org", "dc=example,dc=org"))
        self.assertFalse(dn_matches_base("cn=a,ou=other,dc=example,dc=org", "ou=users,dc=example,dc=org"))

    def test_filter_and_wildcard_matching(self) -> None:
        entry = Entry(
            dn="cn=alice,ou=users,dc=example,dc=org",
            attributes={"objectClass": ["person", "top"], "cn": ["alice"], "uid": ["alice-01"]},
        )
        self.assertTrue(entry_matches(entry, parse_filter("(objectClass=person)")))
        self.assertTrue(entry_matches(entry, parse_filter("(cn=ali*)")))
        self.assertTrue(entry_matches(entry, parse_filter("(&(objectClass=person)(uid=alice-01))")))
        self.assertTrue(entry_matches(entry, parse_filter("(|(cn=bob)(cn=alice))")))
        self.assertFalse(entry_matches(entry, parse_filter("(!(cn=alice))")))
        self.assertFalse(entry_matches(entry, parse_filter("(cn=bob)")))


if __name__ == "__main__":
    unittest.main()
