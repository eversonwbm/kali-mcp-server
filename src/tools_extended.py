"""
=============================================================================
Kali MCP Server - Additional Web Pentest Tools
=============================================================================
Extended tools for comprehensive web application testing
=============================================================================
"""

import warnings
warnings.filterwarnings("ignore")

import sys
import logging
logging.basicConfig(stream=sys.stderr, level=logging.WARNING)

import asyncio
import re
from typing import Optional, Any
from datetime import datetime
from pathlib import Path

from fastmcp import FastMCP
import structlog

from src.validators import (
    validate_target,
    sanitize_input,
    TargetType,
)
from src.formatters import format_generic_output

logger = structlog.get_logger()

# Import the main mcp instance
from src.main import mcp, run_command, save_output, OUTPUT_DIR


# =============================================================================
# HYDRA - Password Cracking
# =============================================================================

@mcp.tool()
async def hydra_attack(
    target: str,
    service: str,
    username: Optional[str] = None,
    username_list: Optional[str] = None,
    password: Optional[str] = None,
    password_list: str = "/usr/share/wordlists/rockyou.txt",
    port: Optional[int] = None,
    threads: int = 16,
    timeout: int = 120,
) -> str:
    """
    Perform password attacks using Hydra.
    
    Args:
        target: Target IP or hostname
        service: Service to attack (ssh, ftp, http-post-form, mysql, smb, rdp, etc.)
        username: Single username to test
        username_list: Path to username wordlist
        password: Single password to test
        password_list: Path to password wordlist (default: rockyou.txt)
        port: Target port (uses default if not specified)
        threads: Number of parallel tasks (default 16, max 64)
        timeout: Command timeout in seconds
    
    Returns:
        Found credentials and attack statistics
    """
    
    target_info = validate_target(target, allowed_types=[TargetType.IP, TargetType.HOSTNAME])
    if not target_info["valid"]:
        return f"❌ Invalid target: {target_info['error']}"
    
    # Validate service
    allowed_services = [
        "ssh", "ftp", "telnet", "smtp", "pop3", "imap",
        "http-get", "http-post", "http-head", "http-post-form", "http-get-form",
        "https-get", "https-post", "https-head", "https-post-form", "https-get-form",
        "mysql", "mssql", "postgres", "oracle", "mongodb",
        "smb", "rdp", "vnc", "ldap", "snmp"
    ]
    
    if service.lower() not in allowed_services:
        return f"❌ Unsupported service: {service}. Allowed: {', '.join(allowed_services)}"
    
    cmd = ["hydra"]
    
    # Username
    if username:
        safe_user = sanitize_input(username, allow_chars="a-zA-Z0-9_.-@")
        cmd.extend(["-l", safe_user])
    elif username_list:
        cmd.extend(["-L", username_list])
    else:
        return "❌ Must provide either username (-l) or username_list (-L)"
    
    # Password
    if password:
        safe_pass = sanitize_input(password, allow_chars="a-zA-Z0-9!@#$%^&*()_+-=")
        cmd.extend(["-p", safe_pass])
    elif password_list:
        cmd.extend(["-P", password_list])
    
    # Threads
    threads = max(1, min(64, threads))
    cmd.extend(["-t", str(threads)])
    
    # Port
    if port and 1 <= port <= 65535:
        cmd.extend(["-s", str(port)])
    
    # Verbose
    cmd.append("-V")
    
    # Target and service
    cmd.extend([target_info["sanitized"], service.lower()])
    
    logger.info("hydra_attack_started", target=target, service=service)
    
    result = await run_command(cmd, timeout=timeout)
    
    formatted = format_generic_output(result["stdout"], "Hydra")
    output_file = save_output("hydra", target, result["stdout"])
    
    return f"""
## 🔐 Hydra Password Attack Results

**Target:** {target}
**Service:** {service}
**Threads:** {threads}
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

{formatted}
"""


# =============================================================================
# AMASS - Subdomain Enumeration
# =============================================================================

@mcp.tool()
async def amass_enum(
    domain: str,
    passive: bool = True,
    active: bool = False,
    brute: bool = False,
    timeout: int = 120,
) -> str:
    """
    Enumerate subdomains using Amass.
    
    Args:
        domain: Target domain (e.g., 'example.com')
        passive: Use passive reconnaissance (default True)
        active: Use active reconnaissance (DNS zone transfers, etc.)
        brute: Perform brute-force subdomain enumeration
        timeout: Command timeout in seconds
    
    Returns:
        Discovered subdomains with IP addresses
    """
    
    target_info = validate_target(domain, allowed_types=[TargetType.HOSTNAME])
    if not target_info["valid"]:
        return f"❌ Invalid domain: {target_info['error']}"
    
    cmd = ["amass", "enum"]
    
    if passive:
        cmd.append("-passive")
    if active:
        cmd.append("-active")
    if brute:
        cmd.append("-brute")
    
    cmd.extend(["-d", target_info["sanitized"]])
    
    logger.info("amass_enum_started", domain=domain)
    
    result = await run_command(cmd, timeout=timeout)
    
    # Parse subdomains
    subdomains = []
    for line in result["stdout"].split('\n'):
        line = line.strip()
        if line and not line.startswith('['):
            subdomains.append(line)
    
    output_file = save_output("amass", domain, result["stdout"])
    
    return f"""
## 🌐 Amass Subdomain Enumeration Results

**Domain:** {domain}
**Mode:** {'Passive' if passive else ''} {'Active' if active else ''} {'Brute' if brute else ''}
**Subdomains Found:** {len(subdomains)}
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

### Discovered Subdomains

{chr(10).join(f'• {s}' for s in subdomains[:100])}
{'...' if len(subdomains) > 100 else ''}
"""


# =============================================================================
# TESTSSL.SH - SSL/TLS Testing
# =============================================================================

@mcp.tool()
async def testssl_scan(
    target: str,
    port: int = 443,
    checks: str = "standard",
    timeout: int = 90,
) -> str:
    """
    Comprehensive SSL/TLS testing using testssl.sh.
    
    Args:
        target: Target hostname or IP
        port: Target port (default 443)
        checks: Test type - 'standard', 'full', 'quick', 'vulnerabilities'
        timeout: Command timeout in seconds
    
    Returns:
        SSL/TLS configuration analysis with vulnerabilities
    """
    
    target_info = validate_target(target, allowed_types=[TargetType.HOSTNAME, TargetType.IP])
    if not target_info["valid"]:
        return f"❌ Invalid target: {target_info['error']}"
    
    cmd = ["testssl.sh"]
    
    check_flags = {
        "standard": [],
        "full": ["--full"],
        "quick": ["-p", "-P"],  # Protocols and preferences only
        "vulnerabilities": ["-U"],  # Vulnerabilities only
    }
    
    cmd.extend(check_flags.get(checks, []))
    cmd.append(f"{target_info['sanitized']}:{port}")
    
    logger.info("testssl_started", target=target, port=port)
    
    result = await run_command(cmd, timeout=timeout)
    
    formatted = format_generic_output(result["stdout"], "testssl.sh")
    output_file = save_output("testssl", target, result["stdout"])
    
    return f"""
## 🔒 testssl.sh SSL/TLS Analysis Results

**Target:** {target}:{port}
**Check Type:** {checks}
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

{formatted}
"""


# =============================================================================
# ARJUN - Parameter Discovery
# =============================================================================

@mcp.tool()
async def arjun_discover(
    target: str,
    method: str = "GET",
    headers: Optional[str] = None,
    threads: int = 5,
    timeout: int = 90,
) -> str:
    """
    Discover hidden HTTP parameters using Arjun.
    
    Args:
        target: Target URL
        method: HTTP method (GET or POST)
        headers: Custom headers (format: 'Header1:Value1,Header2:Value2')
        threads: Number of threads (default 5)
        timeout: Command timeout in seconds
    
    Returns:
        Discovered parameters for the target URL
    """
    
    target_info = validate_target(target, allowed_types=[TargetType.URL])
    if not target_info["valid"]:
        return f"❌ Invalid URL: {target_info['error']}"
    
    cmd = ["arjun", "-u", target_info["sanitized"]]
    
    if method.upper() in ["GET", "POST"]:
        cmd.extend(["-m", method.upper()])
    
    if headers:
        for header in headers.split(","):
            if ":" in header:
                cmd.extend(["--headers", header.strip()])
    
    threads = max(1, min(20, threads))
    cmd.extend(["-t", str(threads)])
    
    logger.info("arjun_discover_started", target=target)
    
    result = await run_command(cmd, timeout=timeout)
    
    formatted = format_generic_output(result["stdout"], "Arjun")
    
    return f"""
## 🔍 Arjun Parameter Discovery Results

**Target:** {target}
**Method:** {method}
**Duration:** {result['duration_seconds']}s

{formatted}
"""


# =============================================================================
# DNSRECON - DNS Reconnaissance
# =============================================================================

@mcp.tool()
async def dnsrecon_scan(
    domain: str,
    scan_type: str = "std",
    timeout: int = 90,
) -> str:
    """
    Perform DNS reconnaissance using DNSRecon.
    
    Args:
        domain: Target domain
        scan_type: Scan type - 'std' (standard), 'brt' (brute force), 
                   'srv' (SRV records), 'axfr' (zone transfer), 'bing' (Bing search)
        timeout: Command timeout in seconds
    
    Returns:
        DNS records and zone information
    """
    
    target_info = validate_target(domain, allowed_types=[TargetType.HOSTNAME])
    if not target_info["valid"]:
        return f"❌ Invalid domain: {target_info['error']}"
    
    cmd = ["dnsrecon", "-d", target_info["sanitized"]]
    
    scan_types = ["std", "brt", "srv", "axfr", "bing", "crt"]
    if scan_type in scan_types:
        cmd.extend(["-t", scan_type])
    
    logger.info("dnsrecon_started", domain=domain, scan_type=scan_type)
    
    result = await run_command(cmd, timeout=timeout)
    
    formatted = format_generic_output(result["stdout"], "DNSRecon")
    output_file = save_output("dnsrecon", domain, result["stdout"])
    
    return f"""
## 🔎 DNSRecon Results

**Domain:** {domain}
**Scan Type:** {scan_type}
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

{formatted}
"""


# =============================================================================
# DROOPESCAN - CMS Scanner
# =============================================================================

@mcp.tool()
async def droopescan_scan(
    target: str,
    cms: str = "drupal",
    threads: int = 4,
    timeout: int = 90,
) -> str:
    """
    Scan CMS (Drupal, WordPress, SilverStripe, Joomla) using Droopescan.
    
    Args:
        target: Target URL
        cms: CMS type - 'drupal', 'wordpress', 'silverstripe', 'joomla', 'moodle'
        threads: Number of threads
        timeout: Command timeout in seconds
    
    Returns:
        CMS version, plugins, themes, and potential vulnerabilities
    """
    
    target_info = validate_target(target, allowed_types=[TargetType.URL])
    if not target_info["valid"]:
        return f"❌ Invalid URL: {target_info['error']}"
    
    allowed_cms = ["drupal", "wordpress", "silverstripe", "joomla", "moodle"]
    if cms.lower() not in allowed_cms:
        return f"❌ Unsupported CMS. Allowed: {', '.join(allowed_cms)}"
    
    cmd = ["droopescan", "scan", cms.lower()]
    cmd.extend(["-u", target_info["sanitized"]])
    
    threads = max(1, min(10, threads))
    cmd.extend(["-t", str(threads)])
    
    logger.info("droopescan_started", target=target, cms=cms)
    
    result = await run_command(cmd, timeout=timeout)
    
    formatted = format_generic_output(result["stdout"], "Droopescan")
    output_file = save_output("droopescan", target, result["stdout"])
    
    return f"""
## 📦 Droopescan CMS Scanner Results

**Target:** {target}
**CMS:** {cms}
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

{formatted}
"""


# =============================================================================
# JOOMSCAN - Joomla Scanner
# =============================================================================

@mcp.tool()
async def joomscan_scan(
    target: str,
    enumerate_components: bool = True,
    timeout: int = 90,
) -> str:
    """
    Scan Joomla CMS sites using JoomScan.
    
    Args:
        target: Target Joomla URL
        enumerate_components: Enumerate installed components
        timeout: Command timeout in seconds
    
    Returns:
        Joomla version, vulnerabilities, and component information
    """
    
    target_info = validate_target(target, allowed_types=[TargetType.URL])
    if not target_info["valid"]:
        return f"❌ Invalid URL: {target_info['error']}"
    
    cmd = ["joomscan", "-u", target_info["sanitized"]]
    
    if enumerate_components:
        cmd.append("-ec")
    
    logger.info("joomscan_started", target=target)
    
    result = await run_command(cmd, timeout=timeout)
    
    formatted = format_generic_output(result["stdout"], "JoomScan")
    output_file = save_output("joomscan", target, result["stdout"])
    
    return f"""
## 🔷 JoomScan Results

**Target:** {target}
**Enumerate Components:** {'Yes' if enumerate_components else 'No'}
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

{formatted}
"""


# =============================================================================
# CURL - HTTP Request Tool
# =============================================================================

@mcp.tool()
async def curl_request(
    url: str,
    method: str = "GET",
    headers: Optional[str] = None,
    data: Optional[str] = None,
    follow_redirects: bool = True,
    show_headers: bool = True,
    timeout: int = 30,
) -> str:
    """
    Make HTTP requests using curl (useful for manual testing).
    
    Args:
        url: Target URL
        method: HTTP method (GET, POST, PUT, DELETE, etc.)
        headers: Custom headers (format: 'Header1:Value1,Header2:Value2')
        data: Request body data
        follow_redirects: Follow HTTP redirects
        show_headers: Include response headers in output
        timeout: Request timeout in seconds
    
    Returns:
        HTTP response with headers and body
    """
    
    target_info = validate_target(url, allowed_types=[TargetType.URL])
    if not target_info["valid"]:
        return f"❌ Invalid URL: {target_info['error']}"
    
    cmd = ["curl", "-s"]
    
    # Method
    if method.upper() in ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]:
        cmd.extend(["-X", method.upper()])
    
    # Headers
    if headers:
        for header in headers.split(","):
            if ":" in header:
                cmd.extend(["-H", header.strip()])
    
    # Data
    if data:
        safe_data = sanitize_input(data, allow_chars="a-zA-Z0-9=&{}\[\]:,\"'_.-")
        cmd.extend(["-d", safe_data])
    
    # Follow redirects
    if follow_redirects:
        cmd.append("-L")
    
    # Show headers
    if show_headers:
        cmd.append("-i")
    
    # Timeout
    cmd.extend(["--max-time", str(min(timeout, 60))])
    
    cmd.append(target_info["sanitized"])
    
    logger.info("curl_request", url=url, method=method)
    
    result = await run_command(cmd, timeout=timeout)
    
    return f"""
## 📡 HTTP Request Results

**URL:** {url}
**Method:** {method}
**Follow Redirects:** {'Yes' if follow_redirects else 'No'}

### Response

```http
{result['stdout'][:5000]}
```
{'...(truncated)' if len(result['stdout']) > 5000 else ''}
"""


# =============================================================================
# HTTPX - HTTP Probing
# =============================================================================

@mcp.tool()
async def httpx_probe(
    targets: str,
    ports: str = "80,443,8080,8443",
    threads: int = 50,
    follow_redirects: bool = True,
    timeout: int = 90,
) -> str:
    """
    Probe HTTP services on multiple hosts using httpx.
    
    Args:
        targets: Single target or comma-separated list of targets
        ports: Ports to probe (comma-separated)
        threads: Number of threads
        follow_redirects: Follow HTTP redirects
        timeout: Command timeout
    
    Returns:
        HTTP probe results with status codes and titles
    """
    
    # Validate targets
    target_list = [t.strip() for t in targets.split(",")]
    valid_targets = []
    
    for target in target_list:
        target_info = validate_target(target, allowed_types=[TargetType.URL, TargetType.HOSTNAME, TargetType.IP])
        if target_info["valid"]:
            valid_targets.append(target_info["sanitized"])
    
    if not valid_targets:
        return "❌ No valid targets provided"
    
    # Write targets to temp file
    targets_file = OUTPUT_DIR / f"httpx_targets_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    targets_file.write_text("\n".join(valid_targets))
    
    cmd = ["httpx", "-l", str(targets_file)]
    
    # Ports
    safe_ports = sanitize_input(ports, allow_chars="0-9,")
    cmd.extend(["-ports", safe_ports])
    
    # Threads
    threads = max(1, min(100, threads))
    cmd.extend(["-threads", str(threads)])
    
    # Follow redirects
    if follow_redirects:
        cmd.append("-follow-redirects")
    
    # Additional info
    cmd.extend(["-status-code", "-title", "-tech-detect"])
    
    logger.info("httpx_probe_started", targets=len(valid_targets))
    
    result = await run_command(cmd, timeout=timeout)
    
    formatted = format_generic_output(result["stdout"], "httpx")
    output_file = save_output("httpx", "multi", result["stdout"])
    
    return f"""
## 🌐 httpx HTTP Probe Results

**Targets Probed:** {len(valid_targets)}
**Ports:** {ports}
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

{formatted}
"""
