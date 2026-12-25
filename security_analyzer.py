
"""
WiFi Security Analyzer
Module 03 - Security Assessment

Assesses Wi-Fi authentication and encryption using information
collected by wifi_scanner.py.

Important:
- Only reports findings supported by collected data.
- Does not assume unknown configurations are insecure.
- Does not claim to verify router settings that are not collected.
"""

from wifi_scanner import get_wifi_information
from network_info import get_network_configuration


def create_finding(check, status, risk, finding, recommendation):
    """Create a consistently structured security finding."""

    return {
        "check": check,
        "status": status,
        "risk": risk,
        "finding": finding,
        "recommendation": recommendation
    }



def assess_authentication(authentication):
    """Assess the detected Wi-Fi authentication method."""

    if not authentication:
        return create_finding(
            "Wi-Fi Authentication",
            "unknown",
            "Unknown",
            "Authentication information was not provided.",
            "Check the Wi-Fi authentication settings through Windows "
            "or the router administration interface."
        )

    auth = str(authentication).strip().lower()

    if not auth or auth in ("unknown", "none reported", "n/a"):
        return create_finding(
            "Wi-Fi Authentication",
            "unknown",
            "Unknown",
            "Authentication information is unknown.",
            "Verify the authentication method before drawing security conclusions."
        )

    if "wep" in auth:
        return create_finding(
            "Wi-Fi Authentication",
            "verified",
            "Critical",
            f"Outdated WEP authentication detected: {authentication}.",
            "Replace WEP with WPA2-AES or WPA3 if supported."
        )

    if "wpa3" in auth:
        return create_finding(
            "Wi-Fi Authentication",
            "verified",
            "Low",
            f"WPA3 authentication detected: {authentication}.",
            "Continue using WPA3 and keep the router firmware updated."
        )

    # Mixed WPA/WPA2 permits legacy WPA authentication.
    if "wpa/wpa2" in auth or "wpa1/wpa2" in auth:
        return create_finding(
            "Wi-Fi Authentication",
            "verified",
            "High",
            f"Mixed legacy WPA/WPA2 authentication detected: {authentication}.",
            "Disable legacy WPA support and use WPA2-AES or WPA3."
        )

    if "wpa2" in auth:
        return create_finding(
            "Wi-Fi Authentication",
            "verified",
            "Low",
            f"WPA2 authentication detected: {authentication}.",
            "WPA2 is a widely used security baseline. Consider WPA3 "
            "if your router and connected devices support it."
        )

    if "wpa" in auth:
        return create_finding(
            "Wi-Fi Authentication",
            "verified",
            "High",
            f"Legacy WPA authentication detected: {authentication}.",
            "Upgrade to WPA2-AES or WPA3. Avoid legacy WPA configurations."
        )

    if "open" in auth or auth in ("none", "no authentication"):
        return create_finding(
            "Wi-Fi Authentication",
            "verified",
            "High",
            "The detected network does not use Wi-Fi authentication.",
            "Enable WPA2-AES or WPA3 authentication. An open network "
            "does not provide Wi-Fi link-layer access protection."
        )

    return create_finding(
        "Wi-Fi Authentication",
        "unknown",
        "Unknown",
        f"Unrecognized authentication value: {authentication}.",
        "Verify this authentication method before assessing its security."
    )



def assess_encryption(encryption):
    """Assess the detected Wi-Fi encryption cipher."""

    if not encryption:
        return create_finding(
            "Wi-Fi Encryption",
            "unknown",
            "Unknown",
            "Encryption information was not provided.",
            "Verify the encryption cipher through Windows or the router."
        )

    cipher = str(encryption).strip().lower()

    if not cipher or cipher in ("unknown", "none reported", "n/a"):
        return create_finding(
            "Wi-Fi Encryption",
            "unknown",
            "Unknown",
            "Encryption information is unknown.",
            "Verify the encryption cipher before drawing security conclusions."
        )

    if "wep" in cipher:
        return create_finding(
            "Wi-Fi Encryption",
            "verified",
            "Critical",
            f"WEP encryption detected: {encryption}.",
            "Replace WEP with modern AES-based encryption, preferably "
            "WPA3 where supported."
        )

    if "tkip" in cipher:
        return create_finding(
            "Wi-Fi Encryption",
            "verified",
            "High",
            f"Outdated TKIP encryption detected: {encryption}.",
            "Disable TKIP and use AES-based CCMP or GCMP encryption."
        )

    if "none" in cipher or cipher == "open":
        return create_finding(
            "Wi-Fi Encryption",
            "verified",
            "High",
            "The detected Wi-Fi connection does not use encryption.",
            "Enable a modern Wi-Fi security configuration using WPA2-AES "
            "or WPA3."
        )

    if any(value in cipher for value in ("ccmp", "gcmp", "aes")):
        return create_finding(
            "Wi-Fi Encryption",
            "verified",
            "Low",
            f"Modern AES-based encryption detected: {encryption}.",
            "Continue using AES-based encryption and keep the router "
            "configuration updated."
        )

    return create_finding(
        "Wi-Fi Encryption",
        "unknown",
        "Unknown",
        f"Unrecognized encryption value: {encryption}.",
        "Verify whether the detected cipher is supported and secure."
    )


def get_not_assessed_checks():
    """
    Return router-side checks that cannot be verified
    using the current data collection modules.
    """

    checks = [
        (
            "WPS Configuration",
            "WPS status cannot be verified using the current modules."
        ),
        (
            "Router Firmware",
            "The router firmware version and update status are unavailable."
        ),
        (
            "Router Administrator Password",
            "Administrator password strength has not been assessed."
        ),
        (
            "Router Firewall",
            "Router firewall configuration has not been verified."
        ),
        (
            "Remote Administration",
            "Remote administration settings have not been verified."
        ),
        (
            "Guest Network Isolation",
            "Guest network isolation has not been verified."
        )
    ]

    return [
        create_finding(
            check,
            "not_assessed",
            "Not assessed",
            description,
            "Check this setting through the router administration interface."
        )
        for check, description in checks
    ]


def determine_overall_risk(findings):
    """Calculate overall risk using verified findings only."""

    risk_order = {
        "Low": 1,
        "Medium": 2,
        "High": 3,
        "Critical": 4
    }

    verified_risks = [
        finding["risk"]
        for finding in findings
        if finding["status"] == "verified"
        and finding["risk"] in risk_order
    ]

    if not verified_risks:
        return "Unknown"

    return max(verified_risks, key=lambda risk: risk_order[risk])


def analyze_wifi_security():
    """
    Collect Wi-Fi and network information and perform
    a basic security assessment.
    """

    findings = []

    # Collect Wi-Fi information.
    try:
        wifi_information = get_wifi_information()
    except Exception as error:
        wifi_information = {
            "status": "error",
            "message": str(error),
            "details": {}
        }

    # Collect network configuration.
    # This is supporting information only. Gateway and DNS
    # values are not used to make security claims.
    try:
        network_information = get_network_configuration()
    except Exception as error:
        network_information = {
            "status": "error",
            "message": str(error)
        }

    wifi_status = wifi_information.get("status", "error")
    wifi_details = wifi_information.get("details", {})

    if not isinstance(wifi_details, dict):
        wifi_details = {}

    if wifi_status != "connected":
        findings.append(
            create_finding(
                "Wi-Fi Security Assessment",
                "unavailable",
                "Unknown",
                "A connected Wi-Fi network could not be confirmed. "
                "Authentication and encryption could not be assessed.",
                "Connect to the Wi-Fi network and run the assessment again."
            )
        )

        findings.extend(get_not_assessed_checks())

        return {
            "status": "unavailable",
            "wifi_information": wifi_information,
            "network_information": network_information,
            "findings": findings,
            "overall_risk": "Unknown",
            "message": "Wi-Fi security assessment could not be completed."
        }

    # Assess authentication and encryption.
    authentication = wifi_details.get("Authentication")
    encryption = wifi_details.get("Encryption")

    findings.append(assess_authentication(authentication))
    findings.append(assess_encryption(encryption))

    # Router-side checks are explicitly not assessed.
    findings.extend(get_not_assessed_checks())

    overall_risk = determine_overall_risk(findings)

    return {
        "status": "completed",
        "wifi_information": wifi_information,
        "network_information": network_information,
        "findings": findings,
        "overall_risk": overall_risk,
        "message": "Wi-Fi security assessment completed."
    }


def display_security_report():
    """Display the security assessment in the terminal."""

    report = analyze_wifi_security()

    print("\n" + "=" * 65)
    print("                 WIFI SECURITY ANALYZER")
    print("                    SECURITY REPORT")
    print("=" * 65)

    print("\nASSESSMENT STATUS")
    print(f"  {report['status'].upper()}")

    wifi = report["wifi_information"]
    details = wifi.get("details", {})

    print("\nWI-FI INFORMATION")

    print(f"  Network: {details.get('Wi-Fi Network', 'Unavailable')}")
    print(f"  Authentication: {details.get('Authentication', 'Unavailable')}")
    print(f"  Encryption: {details.get('Encryption', 'Unavailable')}")
    print(f"  Connection: {details.get('Connection Status', 'Unavailable')}")

    network = report["network_information"]

    print("\nNETWORK CONFIGURATION")
    if network.get("status") == "error":
        print("  Network configuration information unavailable.")
    else:
        gateway = network.get("gateway", {})
        local_ip = network.get("local_ipv4", {})

        gateway_value = (
            gateway.get("value", "Unavailable")
            if isinstance(gateway, dict)
            else "Unavailable"
        )

        ip_value = (
            local_ip.get("value", "Unavailable")
            if isinstance(local_ip, dict)
            else "Unavailable"
        )

        print(f"  Local IPv4: {ip_value}")
        print(f"  Default Gateway: {gateway_value}")

    print("\nSECURITY FINDINGS")
    print("-" * 65)

    for number, finding in enumerate(report["findings"], start=1):
        print(f"\n{number}. {finding['check']}")
        print(f"   Status: {finding['status'].upper()}")
        print(f"   Risk: {finding['risk']}")
        print(f"   Finding: {finding['finding']}")
        print(f"   Recommendation: {finding['recommendation']}")

    print("\n" + "=" * 65)
    print(f"OVERALL RISK (ASSESSED WI-FI SETTINGS): {report['overall_risk'].upper()}")
    print("=" * 65)

    print("\nASSESSMENT LIMITATIONS")
    print(
        "  This assessment uses information collected by the current "
        "Windows networking modules."
    )
    print(
        "  Router-side settings such as WPS, firmware status, "
        "administrator password strength, firewall configuration, "
        "remote administration and guest network isolation cannot "
        "currently be verified."
    )
    print(
        "  Unknown or unassessed settings are not automatically "
        "classified as security weaknesses."
    )

    print("\n" + "=" * 65)


if __name__ == "__main__":
    display_security_report()
