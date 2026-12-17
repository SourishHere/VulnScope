"""Offline tests for literal CPE 2.2 URI conversion."""
import unittest
from scanner.cpe import cpe22_uri_to_cpe23, normalize_cpe

class TestCPEConversion(unittest.TestCase):
    def test_patch_suffix_is_not_split(self):
        self.assertEqual(cpe22_uri_to_cpe23("cpe:/a:openbsd:openssh:4.7p1"), "cpe:2.3:a:openbsd:openssh:4.7p1:*:*:*:*:*:*:*")
    def test_missing_attributes_are_wildcards(self):
        self.assertEqual(cpe22_uri_to_cpe23("cpe:/a:vendor:product"), "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*")
    def test_not_applicable_is_preserved(self):
        self.assertEqual(cpe22_uri_to_cpe23("cpe:/a:v:p:-"), "cpe:2.3:a:v:p:-:*:*:*:*:*:*:*")
    def test_encoded_colon_is_escaped(self):
        self.assertEqual(cpe22_uri_to_cpe23("cpe:/a:v:p:1%3A2"), r"cpe:2.3:a:v:p:1\:2:*:*:*:*:*:*:*")
    def test_encoded_wildcard_is_literal(self):
        self.assertEqual(cpe22_uri_to_cpe23("cpe:/a:v:pro%2Aduct:1"), r"cpe:2.3:a:v:pro\*duct:1:*:*:*:*:*:*:*")
    def test_bad_percent_escape_rejected(self):
        with self.assertRaises(ValueError): cpe22_uri_to_cpe23("cpe:/a:v:p:%ZZ")
    def test_bad_prefix_and_too_many_fields_rejected(self):
        with self.assertRaises(ValueError): cpe22_uri_to_cpe23("cpe:2.3:a:v:p:*:*:*:*:*:*:*")
        with self.assertRaises(ValueError): cpe22_uri_to_cpe23("cpe:/a:v:p:1:u:e:l:s:t:h:o:extra")
    def test_packed_edition_rejected(self):
        with self.assertRaises(ValueError): cpe22_uri_to_cpe23("cpe:/a:v:p:1:u:~edition")
    def test_invalid_cpe_normalizes_to_none(self):
        self.assertIsNone(normalize_cpe("cpe:/a:v:p:%ZZ"))

if __name__ == "__main__": unittest.main()