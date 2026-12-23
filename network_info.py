
import subprocess
import re
import socket
import psutil


def run_windows_command(command):
    """Execute a Windows networking command."""

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True
        )
        return result.stdout

    except FileNotFoundError:
        raise RuntimeError(
            f"Windows command not found: {command[0]}"
        )

    except subprocess.CalledProcessError as error:
        raise RuntimeError(
            f"Windows command failed: {error.stderr.strip()}"
        )


def get_active_adapters():
    """Retrieve network adapter information using Psutil."""

    adapters = []

    try:
        addresses = psutil.net_if_addrs()
        statistics = psutil.net_if_stats()

        for name, stats in statistics.items():

            adapter_addresses = addresses.get(name, [])

            ipv4 = None
            ipv6 = None
            mac = None
            subnet_mask = None

            for address in adapter_addresses:

                if address.family == socket.AF_INET:
                    ipv4 = address.address
                    subnet_mask = address.netmask

                elif address.family == socket.AF_INET6:
                    ipv6 = address.address

                elif address.family == psutil.AF_LINK:
                    mac = address.address

            adapters.append({
                "name": name,
                "is_up": stats.isup,
                "speed_mbps": stats.speed,
                "mtu": stats.mtu,
                "ipv4": ipv4,
                "ipv6": ipv6,
                "mac_address": mac,
                "subnet_mask": subnet_mask
            })

        return {
            "status": "available" if adapters else "unavailable",
            "value": adapters,
            "message": None if adapters else
                "No network adapters were detected."
        }

    except Exception as error:
        return {
            "status": "error",
            "value": None,
            "message": str(error)
        }


def get_default_route():
    """Retrieve the IPv4 default route from Windows."""

    try:
        output = run_windows_command(
            ["route", "print", "-4"]
        )

        routes = []

        for line in output.splitlines():

            parts = line.split()

            if len(parts) < 5:
                continue

            if parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":

                try:
                    metric = int(parts[4])
                except ValueError:
                    continue

                routes.append({
                    "destination": parts[0],
                    "netmask": parts[1],
                    "gateway": parts[2],
                    "interface": parts[3],
                    "metric": metric
                })

        if not routes:
            return {
                "status": "unavailable",
                "value": None,
                "message": "No IPv4 default route was found."
            }

        best_route = min(
            routes,
            key=lambda route: route["metric"]
        )

        return {
            "status": "available",
            "value": best_route,
            "message": None
        }

    except Exception as error:
        return {
            "status": "error",
            "value": None,
            "message": str(error)
        }


def get_dns_servers(adapter_name):
    """Retrieve DNS servers for a specific adapter."""

    try:
        output = run_windows_command(
            ["ipconfig", "/all"]
        )

        current_adapter = None
        collecting_dns = False
        dns_servers = []

        for line in output.splitlines():

            # Detect the beginning of an adapter section.
            header = re.match(
                r"^\s*(?:Wireless LAN adapter|Ethernet adapter|"
                r"Tunnel adapter|Unknown adapter)\s+(.+):\s*$",
                line,
                re.IGNORECASE
            )

            if header:
                current_adapter = header.group(1).strip()
                collecting_dns = False
                continue

            if current_adapter != adapter_name:
                continue

            if re.search(r"DNS Servers\s*\.", line, re.IGNORECASE):
                collecting_dns = True

                value = line.split(":", 1)[-1].strip()

                if value:
                    dns_servers.append(value)

                continue

            if collecting_dns:

                value = line.strip()

                # Additional DNS addresses may appear on
                # subsequent indented lines.
                if value and not ":" in value.split()[0]:
                    dns_servers.append(value)

                else:
                    collecting_dns = False

        # Remove duplicates while preserving their order.
        dns_servers = list(dict.fromkeys(dns_servers))

        return {
            "status": "available" if dns_servers else "unavailable",
            "value": dns_servers,
            "message": None if dns_servers else
                "No DNS servers were found for this adapter."
        }

    except Exception as error:
        return {
            "status": "error",
            "value": None,
            "message": str(error)
        }



def get_network_configuration():
    """Collect the complete network configuration."""

    adapters_result = get_active_adapters()
    route_result = get_default_route()

    configuration = {
        "adapters": adapters_result,
        "default_route": route_result,
        "local_ipv4": {
            "status": "unavailable",
            "value": None,
            "message": "No suitable active IPv4 adapter found."
        },
        "subnet_mask": {
            "status": "unavailable",
            "value": None,
            "message": "Subnet mask unavailable."
        },
        "gateway": {
            "status": route_result["status"],
            "value": None,
            "message": route_result["message"]
        },
        "dns_servers": {
            "status": "unavailable",
            "value": None,
            "message": "DNS configuration unavailable."
        }
    }

    # Stop if adapter information could not be retrieved.
    if adapters_result["status"] != "available":
        return configuration

    adapters = adapters_result["value"]
    selected_adapter = None

    # Case 1: A default route exists.
    # Match its interface IP with the adapter's IPv4 address.
    if route_result["status"] == "available":

        route = route_result["value"]

        configuration["gateway"] = {
            "status": "available",
            "value": route["gateway"],
            "message": None
        }

        for adapter in adapters:
            if adapter["ipv4"] == route["interface"]:
                selected_adapter = adapter
                break

        if selected_adapter is None:
            configuration["local_ipv4"]["message"] = (
                "Default route interface could not be "
                "matched to a network adapter."
            )

    # Case 2: No default route exists.
    # Look for exactly one suitable active IPv4 adapter.
    elif route_result["status"] == "unavailable":

        candidates = [
            adapter for adapter in adapters
            if (
                adapter["is_up"]
                and adapter["ipv4"] is not None
                and not adapter["ipv4"].startswith("127.")
                and not adapter["ipv4"].startswith("169.254.")
            )
        ]

        if len(candidates) == 1:
            selected_adapter = candidates[0]

        elif len(candidates) > 1:
            configuration["local_ipv4"]["message"] = (
                "Multiple active IPv4 adapters were found. "
                "The primary adapter cannot be identified "
                "without a default route."
            )

    # Case 3: An error occurred while retrieving the route.
    # Do not assume that the default route is absent.
    elif route_result["status"] == "error":

        configuration["local_ipv4"]["message"] = (
            "Default route retrieval failed. "
            "The primary adapter cannot be identified reliably."
        )

    # Populate the local network information when an adapter
    # has been identified.
    if selected_adapter is not None:

        configuration["local_ipv4"] = {
            "status": "available",
            "value": selected_adapter["ipv4"],
            "message": None
        }

        if selected_adapter["subnet_mask"]:
            configuration["subnet_mask"] = {
                "status": "available",
                "value": selected_adapter["subnet_mask"],
                "message": None
            }

        else:
            configuration["subnet_mask"]["message"] = (
                "No subnet mask was reported for this adapter."
            )

        # Retrieve DNS servers for the selected adapter.
        configuration["dns_servers"] = get_dns_servers(
            selected_adapter["name"]
        )

    return configuration    
                    
def display_network_information():
    """Display network configuration for testing."""

    result = get_network_configuration()

    print("\n" + "=" * 55)
    print("             WIFI SECURITY ANALYZER")
    print("                NETWORK CONFIGURATION")
    print("=" * 55)

    def display_field(name, field):
        print(f"\n{name}")

        if field["status"] == "available":
            value = field["value"]

            if isinstance(value, list):
                for item in value:
                    print(f"  - {item}")
            else:
                print(f"  {value}")

        else:
            print(f"  {field['status'].upper()}: {field['message']}")

    display_field("LOCAL IPv4", result["local_ipv4"])
    display_field("SUBNET MASK", result["subnet_mask"])
    display_field("DEFAULT GATEWAY", result["gateway"])
    display_field("DNS SERVERS", result["dns_servers"])
    display_field("DEFAULT ROUTE", result["default_route"])

    print("\nNETWORK ADAPTERS")

    adapters = result["adapters"]

    if adapters["status"] == "available":

        for adapter in adapters["value"]:

            print(f"\n  Adapter: {adapter['name']}")
            print(f"  Status: {'Active' if adapter['is_up'] else 'Inactive'}")
            print(f"  IPv4: {adapter['ipv4'] or 'Unavailable'}")
            print(f"  MAC: {adapter['mac_address'] or 'Unavailable'}")
            print(f"  Speed: {adapter['speed_mbps']} Mbps")

    else:
        print(f"  {adapters['status'].upper()}: {adapters['message']}")

    print("\n" + "=" * 55)


if __name__ == "__main__":
    display_network_information()
