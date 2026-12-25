
from security_analyzer import (
    assess_authentication,
    assess_encryption,
    determine_overall_risk,
    analyze_wifi_security,
)


def run_test(name, result, expected_risk, expected_status="verified"):
    actual_risk = result["risk"]
    actual_status = result["status"]

    passed = (
        actual_risk == expected_risk
        and actual_status == expected_status
    )

    status = "PASS" if passed else "FAIL"

    print(f"{status}: {name}")
    print(f"  Expected: {expected_status} / {expected_risk}")
    print(f"  Actual:   {actual_status} / {actual_risk}")
    print()

    return passed


def main():
    print("=" * 60)
    print("WIFI SECURITY ANALYZER - MODULE 03 TESTS")
    print("=" * 60)

    results = []

    # Authentication tests
    results.append(run_test(
        "WPA2-Personal authentication",
        assess_authentication("WPA2-Personal"),
        "Low",
    ))

    results.append(run_test(
        "WPA3-Personal authentication",
        assess_authentication("WPA3-Personal"),
        "Low",
    ))

    results.append(run_test(
        "Legacy WPA authentication",
        assess_authentication("WPA-Personal"),
        "High",
    ))

    results.append(run_test(
        "WEP authentication",
        assess_authentication("WEP"),
        "Critical",
    ))

    results.append(run_test(
        "Open authentication",
        assess_authentication("Open"),
        "High",
    ))

    results.append(run_test(
        "Unknown authentication",
        assess_authentication("Unknown"),
        "Unknown",
        "unknown",
    ))

        # Mixed authentication tests
    results.append(run_test(
        "Mixed WPA/WPA2 authentication",
        assess_authentication("WPA/WPA2-Personal"),
        "High",
    ))

    results.append(run_test(
        "Mixed WPA2/WPA3 authentication",
        assess_authentication("WPA2/WPA3-Personal"),
        "Low",
    ))

    # Encryption tests
    results.append(run_test(
        "CCMP encryption",
        assess_encryption("CCMP"),
        "Low",
    ))

    results.append(run_test(
        "GCMP encryption",
        assess_encryption("GCMP"),
        "Low",
    ))

    results.append(run_test(
        "TKIP encryption",
        assess_encryption("TKIP"),
        "High",
    ))

    results.append(run_test(
        "WEP encryption",
        assess_encryption("WEP"),
        "Critical",
    ))

    results.append(run_test(
        "No encryption",
        assess_encryption("None"),
        "High",
    ))

    results.append(run_test(
        "Unknown encryption",
        assess_encryption("Unknown"),
        "Unknown",
        "unknown",
    ))

    # Overall risk tests
    print("=" * 60)
    print("OVERALL RISK TESTS")
    print("=" * 60)

    test_findings = [
        assess_authentication("WPA2-Personal"),
        assess_encryption("CCMP"),
    ]

    overall = determine_overall_risk(test_findings)
    passed = overall == "Low"

    print(f"{'PASS' if passed else 'FAIL'}: Low overall risk")
    print(f"  Actual: {overall}\n")
    results.append(passed)

    test_findings = [
        assess_authentication("WEP"),
        assess_encryption("CCMP"),
    ]

    overall = determine_overall_risk(test_findings)
    passed = overall == "Critical"

    print(f"{'PASS' if passed else 'FAIL'}: Critical overall risk")
    print(f"  Actual: {overall}\n")
    results.append(passed)

    test_findings = [
        assess_authentication("Unknown"),
        assess_encryption("Unknown"),
    ]

    overall = determine_overall_risk(test_findings)
    passed = overall == "Unknown"

    print(f"{'PASS' if passed else 'FAIL'}: Unknown overall risk")
    print(f"  Actual: {overall}\n")
    results.append(passed)

    # Disconnected Wi-Fi test
    print("=" * 60)
    print("CONNECTION STATUS TEST")
    print("=" * 60)

    report = analyze_wifi_security()

    print("Actual connection status:", report["status"])
    print("Actual overall risk:", report["overall_risk"])

    print(
        "\nNote: This test uses the real connection state. "
        "It does not simulate a disconnected network."
    )

    # Final summary
    passed_count = sum(results)
    total_count = len(results)

    print("=" * 60)
    print(f"TEST SUMMARY: {passed_count}/{total_count} PASSED")
    print("=" * 60)

    if passed_count == total_count:
        print("All tests passed successfully.")
    else:
        print("Some tests failed. Review the results above.")


if __name__ == "__main__":
    main()
