# Simple Port Scanner (Educational)

A lightweight, multi-threaded Python port scanner intended for **educational** and authorized penetration-testing practice only.

**Author:** Ben Siegel

## Summary
This scanner accepts hostnames or IPv4 addresses and a list/range of ports to check. It uses threads for concurrency and a small timeout to speed up scans.

## Features
- Accepts single ports and ranges (e.g. `22,80,8000-8010`)
- Multi-threaded scanning with configurable thread count
- Small and easy to read; great for demonstrating reconnaissance fundamentals

## Usage

### Requirements
- Python 3.8+ (tested on Python 3.10)
- No external packages required (uses standard library)

### Run
```bash
# Make executable (optional)
chmod +x simple_port_scanner.py

# Basic usage
python3 simple_port_scanner.py example.com

# Specify ports and options
python3 simple_port_scanner.py 192.168.1.5 -p 22,80,443,8000-8010 -t 0.7 -T 200
