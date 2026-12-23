
import subprocess
import re


def get_wifi_information():
    """
    Retrieve information about the currently connected Wi-Fi network
    using Windows netsh commands.
    """

    try:
        result = subprocess.run(
            ["netsh", "wlan", "show", "interfaces"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True
        )

        output = result.stdout

        # Information we want to retrieve
        fields = {
            "Name": "Interface Name",
            "Description": "Wi-Fi Adapter",
            "GUID": "Interface GUID",
            "Physical address": "Adapter MAC Address",
            "State": "Connection Status",
            "SSID": "Wi-Fi Network",
            "BSSID": "Access Point MAC Address",
            "Network type": "Network Type",
            "Radio type": "Wi-Fi Standard",
            "Authentication": "Authentication",
            "Cipher": "Encryption",
            "Channel": "Channel",
            "Signal": "Signal Strength",
            "Receive rate (Mbps)": "Receive Link Speed",
            "Transmit rate (Mbps)": "Transmit Link Speed",
        }

        information = {}

        for line in output.splitlines():
            if ":" not in line:
                continue

            key, value = line.split(":", 1)
            key = key.strip()
            value = value.strip()

            if key in fields:
                information[fields[key]] = value

        # Check whether Wi-Fi is connected
        if information.get("Connection Status", "").lower() != "connected":
            return {
                "status": "disconnected",
                "message": "No active Wi-Fi connection was detected.",
                "details": information
            }

        return {
            "status": "connected",
            "message": "Wi-Fi information retrieved successfully.",
            "details": information
        }

    except FileNotFoundError:
        return {
            "status": "error",
            "message": "Windows netsh utility was not found."
        }

    except subprocess.CalledProcessError as error:
        return {
            "status": "error",
            "message": f"Windows command failed: {error}"
        }

    except Exception as error:
        return {
            "status": "error",
            "message": str(error)
        }


def display_wifi_information():
    """Display the retrieved Wi-Fi information."""

    result = get_wifi_information()

    print("\n" + "=" * 50)
    print("          WIFI SECURITY ANALYZER")
    print("             NETWORK SCANNER")
    print("=" * 50)

    if result["status"] == "error":
        print(f"\nERROR: {result['message']}")
        return

    if result["status"] == "disconnected":
        print(f"\nWARNING: {result['message']}")
        return

    print(f"\n{result['message']}\n")

    for name, value in result["details"].items():
        print(f"{name:<25}: {value}")

    print("\n" + "=" * 50)


if __name__ == "__main__":
    display_wifi_information()
