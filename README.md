# Python Web Directory Scanner (pwds)

Python Web Directory Scanner (pwds) is a multithreaded, recursive web directory scanner written in Python. It features root directory structure visualization and automatic calibration to filter out false-positive responses.

## Features
- **Recursive Scanning**: Automatically queues discovered subdirectories for further scanning within a specified recursion depth (via the optional `--depth` flag).
- **Auto-Calibration**: Before launching the main scan, the tool sends a deliberately invalid request to measure the `Content-Length` of the "File Not Found" response. This allows it to dynamically filter out false positives (Wildcard/Custom 404s), including protected files like `.ht*` that return a Soft 404.
- **Rich Output**: Uses the `rich` library to deliver a clean, visually appealing terminal user interface.

## Demo
![Demo](img/pwds_0_4.png)

## Usage
```bash
python pwds.py --target 192.168.0.1 --wordlist wordlist.txt [optional flags]
```

Examples:
```bash
python pwds.py --target 192.168.0.1 --wordlist wordlist.txt
python pwds.py --target example.com --wordlist wordlist.txt --match-codes 301,500 -rt 10 -H BUG-BOUNTY:12345QWERT
```

## Options & Flags
```text
--target        Target host or IP address to scan (e.g., 192.168.0.1)
--wordlist      Path to the wordlist file (e.g., wordlist.txt)
--depth         Maximum recursion depth (default: 2)
--match-codes   Comma-separated list of HTTP status codes to match (default: 200,301,302,401,403)
--extensions    Comma-separated list of extensions to append, e.g., .zip,.bak,.gz,.tar.gz
--no-recursion  Disables recursive scanning entirely
--user-agent    Sets a custom User-Agent header for requests
--proxy         Routes all traffic through the specified proxy URL
--header        Adds a custom HTTP header (Format: "Name: Value") to every request
--rate-limit    Scan rate limit (requests per second)
```

## Installation & Setup

```bash
# 1. Clone the repository
git clone https://github.com/btwnglxs/pwds
cd pwds

# 2. Install required dependencies
pip install -r requirements.txt

# 3. Run the tool
python pwds.py -t 192.168.0.1 -w wordlist.txt
```

# Disclaimer
This web directory scanner was created strictly for educational purposes, research, CTF challenges, and authorized content discovery (such as approved penetration tests and bug bounty programs). It must only be run against targets for which you have explicit, prior written permission from the owner, and within the defined program scope and rate limits.
Unauthorized scanning or enumeration of computer systems and web applications may violate applicable laws and platform policies. The user assumes full responsibility for complying with all local, state, national, and international laws, as well as configuring flags like `--rate-limit` responsibly to avoid unintended load or service disruption.
This software is provided "as is", without warranty of any kind, under the terms of the MIT License. The author assumes no liability and is not responsible for any misuse, unauthorized testing, service disruption, or damage caused by this tool.
