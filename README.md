# Home Network Security Agent

**Author:** Sara Ali  
**Date:** December 2025  
**Tech Stack:** Python, Nmap  

---

## Overview

The **Home Network Security Agent** is an autonomous Python-based agent that scans and analyzes devices on a home network.  
It identifies **open ports**, flags **potential security vulnerabilities**, and generates **actionable remediation reports**.  

This project demonstrates **agentic pipelines**: sensing, analyzing, reasoning, and reporting — concepts directly transferable to autonomous ML agents.

---

## Features

- **Autonomous Network Discovery**  
  Detects all active devices on a given network range.

- **Port Scanning & Vulnerability Analysis**  
  Scans common IoT and legacy service ports, flags insecure services like FTP, Telnet, and unencrypted HTTP.

- **Automated Reasoning & Reporting**  
  Generates detailed, structured security reports with prioritized recommendations.

- **Safe to Run**  
  Designed to scan only authorized home networks; ethical and secure.

---

## Demo vs Real Scan

- `demo_network_scan.py` – Simulates network scanning for portfolio purposes. Safe to run anywhere.  
- `home_network_security_agent.py` – Performs **actual Nmap scans** on your authorized network. Produces real reports in `reports/`.

---

## How It Works

1. **Discover Devices** – Pings all devices on the specified network range.  
2. **Scan Ports** – Checks each device for open TCP ports.  
3. **Analyze Security** – Flags insecure or exposed services.  
4. **Generate Reports** – Saves a timestamped report with open ports, issues, and remediation recommendations.

---

## Installation

Install Python dependencies:

pip3 install python-nmap


Ensure Nmap is installed on your system. For macOS:

brew install nmap


1. Clone the repository:

```bash


