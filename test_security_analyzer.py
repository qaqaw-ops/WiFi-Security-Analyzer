
import unittest

from security_analyzer import (
    assess_authentication,
    assess_encryption,
    determine_overall_risk,
)


class TestAuthentication(unittest.TestCase):

    def test_wpa2_personal(self):
        result = assess_authentication("WPA2-Personal")
        self.assertEqual(result["risk"], "Low")
        self.assertEqual(result["status"], "verified")

    def test_wpa3_personal(self):
        result = assess_authentication("WPA3-Personal")
        self.assertEqual(result["risk"], "Low")
        self.assertEqual(result["status"], "verified")

    def test_legacy_wpa(self):
        result = assess_authentication("WPA-Personal")
        self.assertEqual(result["risk"], "High")
        self.assertEqual(result["status"], "verified")

    def test_wep(self):
        result = assess_authentication("WEP")
        self.assertEqual(result["risk"], "Critical")
        self.assertEqual(result["status"], "verified")

    def test_open_authentication(self):
        result = assess_authentication("Open")
        self.assertEqual(result["risk"], "High")
        self.assertEqual(result["status"], "verified")

    def test_unknown_authentication(self):
        result = assess_authentication("Unknown")
        self.assertEqual(result["risk"], "Unknown")
        self.assertEqual(result["status"], "unknown")

    def test_mixed_wpa_wpa2(self):
        result = assess_authentication("WPA/WPA2-Personal")
        self.assertEqual(result["risk"], "High")
        self.assertEqual(result["status"], "verified")

    def test_mixed_wpa2_wpa3(self):
        result = assess_authentication("WPA2/WPA3-Personal")
        self.assertEqual(result["risk"], "Low")
        self.assertEqual(result["status"], "verified")


class TestEncryption(unittest.TestCase):

    def test_ccmp(self):
        result = assess_encryption("CCMP")
        self.assertEqual(result["risk"], "Low")
        self.assertEqual(result["status"], "verified")

    def test_gcmp(self):
        result = assess_encryption("GCMP")
        self.assertEqual(result["risk"], "Low")
        self.assertEqual(result["status"], "verified")

    def test_tkip(self):
        result = assess_encryption("TKIP")
        self.assertEqual(result["risk"], "High")
        self.assertEqual(result["status"], "verified")

    def test_wep_encryption(self):
        result = assess_encryption("WEP")
        self.assertEqual(result["risk"], "Critical")
        self.assertEqual(result["status"], "verified")

    def test_no_encryption(self):
        result = assess_encryption("None")
        self.assertEqual(result["risk"], "High")
        self.assertEqual(result["status"], "verified")

    def test_unknown_encryption(self):
        result = assess_encryption("Unknown")
        self.assertEqual(result["risk"], "Unknown")
        self.assertEqual(result["status"], "unknown")


class TestOverallRisk(unittest.TestCase):

    def test_low_overall_risk(self):
        findings = [
            assess_authentication("WPA2-Personal"),
            assess_encryption("CCMP"),
        ]
        self.assertEqual(determine_overall_risk(findings), "Low")

    def test_critical_overall_risk(self):
        findings = [
            assess_authentication("WEP"),
            assess_encryption("CCMP"),
        ]
        self.assertEqual(determine_overall_risk(findings), "Critical")

    def test_unknown_overall_risk(self):
        findings = [
            assess_authentication("Unknown"),
            assess_encryption("Unknown"),
        ]
        self.assertEqual(determine_overall_risk(findings), "Unknown")


if __name__ == "__main__":
    unittest.main(verbosity=2)
