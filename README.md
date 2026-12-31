# WiFi Security Analyzer

A Python-based Windows application for collecting Wi-Fi and network configuration information and assessing basic wireless network security.

## Overview

WiFi Security Analyzer is a software development project focused on wireless network monitoring, network configuration analysis, and basic Wi-Fi security assessment.

The application uses Python and Windows networking utilities to collect information about the active wireless connection and evaluate its authentication and encryption configuration.

The project is being developed with an emphasis on modular architecture, practical networking concepts, and maintainable Python code.

## Features

### 1. Wi-Fi Scanner

Collects information about the active wireless connection using Windows networking utilities.

Information includes:
- Wireless network name (SSID)
- Wi-Fi adapter information
- BSSID
- Connection status
- Wi-Fi standard
- Authentication method
- Encryption type
- Wireless channel
- Signal strength
- Receive and transmit link speeds

### 2. Network Configuration

Collects network configuration information from Windows.

Information includes:
- Local IPv4 address
- Subnet mask
- Default gateway
- DNS servers
- Active network adapter information
- Default network route

### 3. Wi-Fi Security Assessment

Evaluates the authentication and encryption configuration of the connected wireless network.

Implemented assessment areas include:
- WPA2 and WPA3 authentication
- Legacy WPA authentication
- WEP authentication
- Open authentication
- Encryption assessment
- Overall risk classification
- Security recommendations

Router-side security settings that cannot be verified through the available Windows networking interfaces are explicitly marked as not assessed.

### 4. Automated Testing

The security assessment module includes automated tests using Python's built-in `unittest` framework.

Current test coverage includes:
- Authentication assessment
- Encryption assessment
- Overall security risk classification

## Project Structure

```text
WiFi-Security-Analyzer/
│
├── .vscode/
│   ├── extensions.json
│   └── settings.json
│
├── wifi_scanner.py
├── network_info.py
├── security_analyzer.py
├── test_security_analyzer.py
│
├── requirements.txt
├── .gitignore
└── README.md

## Technologies

- Python
- Windows networking utilities (`netsh`)
- psutil
- pandas
- unittest
- Git and GitHub

## Requirements

- Windows 10 or Windows 11
- Python 3.14.3 (development and testing environment)
- Active network adapter for live network information

## Installation

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/WiFi-Security-Analyzer.git
cd WiFi-Security-Analyzer
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it in PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Usage

Run the Wi-Fi scanner:

```bash
python wifi_scanner.py
```

Run the network configuration module:

```bash
python network_info.py
```

Run the security assessment module:

```bash
python security_analyzer.py
```

## Testing

Run the automated test suite:

```bash
python -m unittest discover -s . -p "test_*.py" -v
```

The current security assessment test suite contains 17 automated tests.

## Current Limitations

- The application currently targets Windows networking interfaces.
- Router-side settings such as WPS, firmware status, administrator password strength, and firewall configuration cannot currently be verified automatically.
- Internet performance measurement is planned for a future development stage.
- Further functionality, testing, and documentation are planned.

## Project Status

**Version:** 1.0 (in development)

Implemented modules:
- Module 01 – Wi-Fi Scanner
- Module 02 – Network Configuration
- Module 03 – Security Assessment

Future development will focus on internet performance measurement, additional network analysis capabilities, and improvements to the user interface.

## Disclaimer

This project is intended for educational purposes and basic network security assessment.

Only use network analysis capabilities on networks you own or have permission to inspect.

## Author

Developed as an independent software development project focused on networking, telecommunications, and cybersecurity.