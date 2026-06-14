#!/usr/bin/env python3
"""
main.py
SOCGuard Pro — standalone entry point (alternative to the installed `socguard` command).

Usage:
    python main.py scan --file samples/auth.log
    python main.py monitor --file samples/auth.log
    python main.py enrich --ioc samples/iocs.txt
    python main.py report --file samples/auth.log --format html
    python main.py score --file samples/auth.log
"""
from socguard.cli import cli

if __name__ == "__main__":
    cli()
