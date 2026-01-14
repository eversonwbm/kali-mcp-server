"""
=============================================================================
Kali MCP Server - Main Application
=============================================================================
Web Penetration Testing Tools exposed via Model Context Protocol (MCP)
=============================================================================
"""

# Suppress ALL warnings and redirect any output to stderr
import sys
import os
import warnings

# Suppress all warnings
warnings.filterwarnings("ignore")
os.environ["PYTHONWARNINGS"] = "ignore"

# Ensure structlog and other loggers don't write to stdout
import logging
logging.basicConfig(stream=sys.stderr, level=logging.WARNING)

import asyncio
import json
import re
import shlex
import subprocess
from datetime import datetime
from typing import Optional, Any
from pathlib import Path

from fastmcp import FastMCP
from pydantic import BaseModel, Field, field_validator

# Configure structlog to use stderr
import structlog
structlog.configure(
    wrapper_class=structlog.make_filtering_bound_logger(logging.WARNING),
    logger_factory=structlog.PrintLoggerFactory(file=sys.stderr),
)

from src.validators import (
    validate_target,
    validate_port_range,
    validate_wordlist_path,
    sanitize_input,
    TargetType,
)
from src.formatters import (
    format_nmap_output,
    format_nikto_output,
    format_sqlmap_output,
    format_wpscan_output,
    format_dirb_output,
    format_searchsploit_output,
    format_generic_output,
)
from src.config import Settings

# =============================================================================
# Configuration & Logging
# =============================================================================
settings = Settings()
logger = structlog.get_logger()

# Initialize FastMCP server
mcp = FastMCP(
    name="kali-pentest-mcp",
)

# Register web analysis tools (replaces Chrome browser interaction)
from src.tools_web import register_web_tools
register_web_tools(mcp)

# =============================================================================
# Constants
# =============================================================================
DEFAULT_TIMEOUT = 300  # 5 minutes
MAX_TIMEOUT = 3600     # 1 hour
OUTPUT_DIR = Path("/app/outputs")
WORDLIST_DIR = Path("/app/wordlists")

# =============================================================================
# Utility Functions
# =============================================================================

async def run_command(
    cmd: list[str],
    timeout: int = DEFAULT_TIMEOUT,
    capture_stderr: bool = True,
) -> dict[str, Any]:
    """Execute a command asynchronously with timeout and error handling."""
    
    start_time = datetime.now()
    
    try:
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE if capture_stderr else None,
            limit=10 * 1024 * 1024,  # 10MB buffer
        )
        
        stdout, stderr = await asyncio.wait_for(
            process.communicate(),
            timeout=min(timeout, MAX_TIMEOUT),
        )
        
        duration = (datetime.now() - start_time).total_seconds()
        
        return {
            "success": process.returncode == 0,
            "return_code": process.returncode,
            "stdout": stdout.decode("utf-8", errors="replace"),
            "stderr": stderr.decode("utf-8", errors="replace") if stderr else "",
            "duration_seconds": round(duration, 2),
            "command": " ".join(cmd),
        }
        
    except asyncio.TimeoutError:
        duration = (datetime.now() - start_time).total_seconds()
        return {
            "success": False,
            "error": f"Command timed out after {timeout} seconds",
            "stdout": "",
            "stderr": "",
            "duration_seconds": round(duration, 2),
            "command": " ".join(cmd),
        }
    except Exception as e:
        duration = (datetime.now() - start_time).total_seconds()
        logger.error("command_execution_error", error=str(e), command=cmd)
        return {
            "success": False,
            "error": str(e),
            "stdout": "",
            "stderr": "",
            "duration_seconds": round(duration, 2),
            "command": " ".join(cmd),
        }


def save_output(tool_name: str, target: str, content: str) -> str:
    """Save tool output to file and return the path."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = re.sub(r"[^\w\-.]", "_", target)[:50]
    filename = f"{tool_name}_{safe_target}_{timestamp}.txt"
    filepath = OUTPUT_DIR / filename
    
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    filepath.write_text(content)
    
    return str(filepath)


# =============================================================================
# NMAP - Network Scanner
# =============================================================================

@mcp.tool()
async def nmap_scan(
    target: str,
    ports: Optional[str] = None,
    scan_type: str = "default",
    scripts: Optional[str] = None,
    timing: int = 3,
    additional_args: Optional[str] = None,
    timeout: int = 120,
) -> str:
    """
    Perform network scanning using Nmap.
    
    Args:
        target: Target IP, hostname, or CIDR range (e.g., '192.168.1.1', 'example.com', '10.0.0.0/24')
        ports: Port specification (e.g., '80,443', '1-1000', 'top100')
        scan_type: Scan type - 'default', 'syn', 'connect', 'udp', 'version', 'aggressive', 'vuln'
        scripts: NSE scripts to run (e.g., 'http-enum', 'vuln', 'default,safe')
        timing: Timing template 0-5 (0=paranoid, 5=insane), default 3
        additional_args: Additional nmap arguments (sanitized)
        timeout: Command timeout in seconds (default 600)
    
    Returns:
        Formatted scan results with open ports, services, and vulnerabilities found
    """
    
    # Validate target
    target_info = validate_target(target)
    if not target_info["valid"]:
        return f"❌ Invalid target: {target_info['error']}"
    
    # Build command
    cmd = ["nmap"]
    
    # Timing template
    timing = max(0, min(5, timing))
    cmd.extend([f"-T{timing}"])
    
    # Scan type
    scan_types = {
        "default": [],
        "syn": ["-sS"],
        "connect": ["-sT"],
        "udp": ["-sU"],
        "version": ["-sV"],
        "aggressive": ["-A"],
        "vuln": ["--script", "vuln"],
    }
    cmd.extend(scan_types.get(scan_type, []))
    
    # Ports
    if ports:
        if ports.lower() == "top100":
            cmd.extend(["--top-ports", "100"])
        elif ports.lower() == "top1000":
            cmd.extend(["--top-ports", "1000"])
        elif validate_port_range(ports):
            cmd.extend(["-p", ports])
        else:
            return f"❌ Invalid port specification: {ports}"
    
    # NSE Scripts
    if scripts:
        safe_scripts = sanitize_input(scripts, allow_chars="a-zA-Z0-9,_-")
        if safe_scripts:
            cmd.extend(["--script", safe_scripts])
    
    # Additional args (limited safe options)
    if additional_args:
        safe_args = sanitize_input(additional_args, allow_chars="a-zA-Z0-9 -")
        allowed_flags = ["-v", "-vv", "-O", "--osscan-guess", "-n", "-Pn", "--open"]
        for arg in safe_args.split():
            if arg in allowed_flags:
                cmd.append(arg)
    
    # Output format
    cmd.extend(["-oN", "-"])  # Normal output to stdout
    
    # Target
    cmd.append(target_info["sanitized"])
    
    logger.info("nmap_scan_started", target=target, scan_type=scan_type)
    
    result = await run_command(cmd, timeout=timeout)
    
    if not result["success"]:
        return f"❌ Nmap scan failed: {result.get('error', result.get('stderr', 'Unknown error'))}"
    
    # Format and save output
    formatted = format_nmap_output(result["stdout"])
    output_file = save_output("nmap", target, result["stdout"])
    
    return f"""
## 🔍 Nmap Scan Results

**Target:** {target}
**Scan Type:** {scan_type}
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

{formatted}
"""


# =============================================================================
# NIKTO - Web Server Scanner
# =============================================================================

@mcp.tool()
async def nikto_scan(
    target: str,
    port: int = 80,
    ssl: bool = False,
    tuning: Optional[str] = None,
    plugins: Optional[str] = None,
    timeout: int = 120,
) -> str:
    """
    Scan web servers for vulnerabilities using Nikto.
    
    Args:
        target: Target URL or IP address
        port: Target port (default 80)
        ssl: Use SSL/HTTPS (default False)
        tuning: Scan tuning options (e.g., '123bde' for specific tests)
                1=Interesting File, 2=Misconfiguration, 3=Information Disclosure,
                4=Injection (XSS/Script), 5=Remote File Retrieval, 6=Denial of Service,
                7=Remote File Retrieval, 8=Command Execution, 9=SQL Injection,
                0=File Upload, a=Authentication Bypass, b=Software Identification,
                c=Remote Source Inclusion, d=WebService, e=Admin Console
        plugins: Specific plugins to run (comma-separated)
        timeout: Command timeout in seconds (default 600)
    
    Returns:
        Formatted vulnerability report with findings and recommendations
    """
    
    # Validate target
    target_info = validate_target(target, allowed_types=[TargetType.URL, TargetType.IP, TargetType.HOSTNAME])
    if not target_info["valid"]:
        return f"❌ Invalid target: {target_info['error']}"
    
    # Build command
    cmd = ["nikto"]
    
    # Host
    cmd.extend(["-h", target_info["sanitized"]])
    
    # Port
    if 1 <= port <= 65535:
        cmd.extend(["-p", str(port)])
    
    # SSL
    if ssl:
        cmd.append("-ssl")
    
    # Tuning
    if tuning:
        safe_tuning = sanitize_input(tuning, allow_chars="0-9a-e")
        if safe_tuning:
            cmd.extend(["-Tuning", safe_tuning])
    
    # Plugins
    if plugins:
        safe_plugins = sanitize_input(plugins, allow_chars="a-zA-Z0-9,_-")
        if safe_plugins:
            cmd.extend(["-Plugins", safe_plugins])
    
    # Output format
    cmd.extend(["-Format", "txt", "-nointeractive"])
    
    logger.info("nikto_scan_started", target=target, port=port, ssl=ssl)
    
    result = await run_command(cmd, timeout=timeout)
    
    if not result["success"] and "ERROR" in result.get("stdout", ""):
        return f"❌ Nikto scan failed: {result.get('stderr', result.get('stdout', 'Unknown error'))}"
    
    formatted = format_nikto_output(result["stdout"])
    output_file = save_output("nikto", target, result["stdout"])
    
    return f"""
## 🔎 Nikto Web Scanner Results

**Target:** {target}:{port}
**SSL:** {'Yes' if ssl else 'No'}
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

{formatted}
"""


# =============================================================================
# SQLMAP - SQL Injection Tool
# =============================================================================

@mcp.tool()
async def sqlmap_scan(
    target_url: str,
    data: Optional[str] = None,
    parameter: Optional[str] = None,
    level: int = 1,
    risk: int = 1,
    technique: Optional[str] = None,
    dbms: Optional[str] = None,
    tables: bool = False,
    dump: bool = False,
    timeout: int = 120,
) -> str:
    """
    Test for SQL injection vulnerabilities using SQLMap.
    
    Args:
        target_url: Target URL with parameters (e.g., 'http://example.com/page?id=1')
        data: POST data string (e.g., 'username=admin&password=test')
        parameter: Specific parameter to test (e.g., 'id')
        level: Level of tests (1-5, higher = more tests)
        risk: Risk of tests (1-3, higher = more aggressive)
        technique: SQL injection techniques to use:
                   B=Boolean-based, E=Error-based, U=UNION, S=Stacked,
                   T=Time-based, Q=Inline queries (e.g., 'BEUST')
        dbms: Force specific DBMS (mysql, postgresql, mssql, oracle, etc.)
        tables: Enumerate database tables
        dump: Dump database table entries (use responsibly!)
        timeout: Command timeout in seconds (default 600)
    
    Returns:
        SQL injection vulnerability findings and database information
    """
    
    # Validate URL
    target_info = validate_target(target_url, allowed_types=[TargetType.URL])
    if not target_info["valid"]:
        return f"❌ Invalid target URL: {target_info['error']}"
    
    # Build command
    cmd = ["sqlmap", "-u", target_info["sanitized"], "--batch"]  # --batch for non-interactive
    
    # POST data
    if data:
        safe_data = sanitize_input(data, allow_chars="a-zA-Z0-9=&_-")
        cmd.extend(["--data", safe_data])
    
    # Specific parameter
    if parameter:
        safe_param = sanitize_input(parameter, allow_chars="a-zA-Z0-9_")
        cmd.extend(["-p", safe_param])
    
    # Level and Risk
    level = max(1, min(5, level))
    risk = max(1, min(3, risk))
    cmd.extend(["--level", str(level), "--risk", str(risk)])
    
    # Technique
    if technique:
        safe_technique = sanitize_input(technique, allow_chars="BEUSTQ")
        if safe_technique:
            cmd.extend(["--technique", safe_technique])
    
    # DBMS
    if dbms:
        allowed_dbms = ["mysql", "postgresql", "mssql", "oracle", "sqlite", "access", "firebird", "sybase", "maxdb", "db2"]
        if dbms.lower() in allowed_dbms:
            cmd.extend(["--dbms", dbms.lower()])
    
    # Enumeration options
    if tables:
        cmd.append("--tables")
    if dump:
        cmd.append("--dump")
    
    # Safety options
    cmd.extend(["--threads", "1"])  # Single thread to avoid issues
    
    logger.info("sqlmap_scan_started", target=target_url, level=level, risk=risk)
    
    result = await run_command(cmd, timeout=timeout)
    
    formatted = format_sqlmap_output(result["stdout"])
    output_file = save_output("sqlmap", target_url, result["stdout"])
    
    return f"""
## 💉 SQLMap Injection Test Results

**Target:** {target_url}
**Level:** {level} | **Risk:** {risk}
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

{formatted}
"""


# =============================================================================
# WPSCAN - WordPress Security Scanner
# =============================================================================

@mcp.tool()
async def wpscan_scan(
    target: str,
    enumerate: Optional[str] = None,
    plugins_detection: str = "passive",
    api_token: Optional[str] = None,
    timeout: int = 120,
) -> str:
    """
    Scan WordPress sites for vulnerabilities using WPScan.
    
    Args:
        target: Target WordPress URL (e.g., 'http://example.com/wordpress')
        enumerate: What to enumerate - comma-separated list:
                   vp=Vulnerable plugins, ap=All plugins, p=Popular plugins,
                   vt=Vulnerable themes, at=All themes, t=Popular themes,
                   tt=Timthumbs, cb=Config backups, dbe=Db exports,
                   u=Users, m=Media
        plugins_detection: Plugin detection mode - 'passive', 'aggressive', or 'mixed'
        api_token: WPScan API token for vulnerability data (optional)
        timeout: Command timeout in seconds (default 600)
    
    Returns:
        WordPress security assessment with vulnerabilities and recommendations
    """
    
    # Validate URL
    target_info = validate_target(target, allowed_types=[TargetType.URL])
    if not target_info["valid"]:
        return f"❌ Invalid target URL: {target_info['error']}"
    
    # Build command
    cmd = ["wpscan", "--url", target_info["sanitized"], "--no-banner"]
    
    # Enumeration
    if enumerate:
        allowed_enum = ["vp", "ap", "p", "vt", "at", "t", "tt", "cb", "dbe", "u", "m"]
        safe_enum = []
        for e in enumerate.lower().split(","):
            if e.strip() in allowed_enum:
                safe_enum.append(e.strip())
        if safe_enum:
            cmd.extend(["--enumerate", ",".join(safe_enum)])
    
    # Plugin detection
    if plugins_detection in ["passive", "aggressive", "mixed"]:
        cmd.extend(["--plugins-detection", plugins_detection])
    
    # API token (from environment or parameter)
    token = api_token or os.environ.get("WPSCAN_API_TOKEN")
    if token:
        cmd.extend(["--api-token", token])
    
    # Output format
    cmd.append("--format=cli")
    
    logger.info("wpscan_started", target=target)
    
    result = await run_command(cmd, timeout=timeout)
    
    formatted = format_wpscan_output(result["stdout"])
    output_file = save_output("wpscan", target, result["stdout"])
    
    return f"""
## 🔵 WPScan WordPress Security Results

**Target:** {target}
**Plugin Detection:** {plugins_detection}
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

{formatted}
"""


# =============================================================================
# DIRB / GOBUSTER - Directory Brute Force
# =============================================================================

@mcp.tool()
async def dirb_scan(
    target: str,
    wordlist: str = "common",
    extensions: Optional[str] = None,
    user_agent: Optional[str] = None,
    cookie: Optional[str] = None,
    recursive: bool = False,
    timeout: int = 120,
) -> str:
    """
    Discover hidden directories and files using DIRB.
    
    Args:
        target: Target URL (e.g., 'http://example.com')
        wordlist: Wordlist to use - 'common', 'big', 'small', or custom path
        extensions: File extensions to append (e.g., 'php,html,txt,bak')
        user_agent: Custom User-Agent string
        cookie: Cookie to include in requests
        recursive: Enable recursive scanning
        timeout: Command timeout in seconds (default 600)
    
    Returns:
        Discovered directories and files with response codes
    """
    
    # Validate URL
    target_info = validate_target(target, allowed_types=[TargetType.URL])
    if not target_info["valid"]:
        return f"❌ Invalid target URL: {target_info['error']}"
    
    # Build command
    cmd = ["dirb", target_info["sanitized"]]
    
    # Wordlist
    wordlist_map = {
        "common": "/usr/share/dirb/wordlists/common.txt",
        "big": "/usr/share/dirb/wordlists/big.txt",
        "small": "/usr/share/dirb/wordlists/small.txt",
        "vulns": "/usr/share/dirb/wordlists/vulns/",
    }
    
    wl_path = wordlist_map.get(wordlist.lower(), wordlist)
    if validate_wordlist_path(wl_path):
        cmd.append(wl_path)
    else:
        cmd.append(wordlist_map["common"])
    
    # Extensions
    if extensions:
        safe_ext = sanitize_input(extensions, allow_chars="a-zA-Z0-9,")
        if safe_ext:
            cmd.extend(["-X", f".{safe_ext.replace(',', ',.')}"])
    
    # User-Agent
    if user_agent:
        safe_ua = sanitize_input(user_agent, allow_chars="a-zA-Z0-9 /._-")[:200]
        cmd.extend(["-a", safe_ua])
    
    # Cookie
    if cookie:
        safe_cookie = sanitize_input(cookie, allow_chars="a-zA-Z0-9=;_-")[:500]
        cmd.extend(["-c", safe_cookie])
    
    # Recursive
    if recursive:
        cmd.append("-r")
    
    # Non-interactive
    cmd.append("-S")  # Silent mode (no prompts)
    
    logger.info("dirb_scan_started", target=target, wordlist=wordlist)
    
    result = await run_command(cmd, timeout=timeout)
    
    formatted = format_dirb_output(result["stdout"])
    output_file = save_output("dirb", target, result["stdout"])
    
    return f"""
## 📂 DIRB Directory Discovery Results

**Target:** {target}
**Wordlist:** {wordlist}
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

{formatted}
"""


# =============================================================================
# GOBUSTER - Fast Directory/DNS Bruteforcer
# =============================================================================

@mcp.tool()
async def gobuster_scan(
    target: str,
    mode: str = "dir",
    wordlist: str = "common",
    extensions: Optional[str] = None,
    threads: int = 10,
    status_codes: str = "200,204,301,302,307,401,403",
    timeout: int = 120,
) -> str:
    """
    Fast directory/file/DNS enumeration using Gobuster.
    
    Args:
        target: Target URL for dir mode, domain for dns/vhost mode
        mode: Scan mode - 'dir' (directories), 'dns' (subdomains), 'vhost' (virtual hosts)
        wordlist: Wordlist name - 'common', 'big', 'medium', 'subdomains', or custom path
        extensions: File extensions for dir mode (e.g., 'php,html,txt')
        threads: Number of concurrent threads (default 10, max 50)
        status_codes: HTTP status codes to consider valid (dir mode)
        timeout: Command timeout in seconds (default 600)
    
    Returns:
        Discovered directories, subdomains, or virtual hosts
    """
    
    # Validate target based on mode
    if mode == "dir":
        target_info = validate_target(target, allowed_types=[TargetType.URL])
    else:
        target_info = validate_target(target, allowed_types=[TargetType.HOSTNAME, TargetType.IP])
    
    if not target_info["valid"]:
        return f"❌ Invalid target: {target_info['error']}"
    
    # Build command
    cmd = ["gobuster", mode]
    
    # Target
    if mode == "dir":
        cmd.extend(["-u", target_info["sanitized"]])
    else:
        cmd.extend(["-d", target_info["sanitized"]])
    
    # Wordlist
    wordlist_map = {
        "common": "/usr/share/wordlists/dirb/common.txt",
        "big": "/usr/share/wordlists/dirb/big.txt",
        "medium": "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
        "subdomains": "/usr/share/wordlists/amass/subdomains-top1mil-5000.txt",
    }
    
    wl_path = wordlist_map.get(wordlist.lower(), wordlist)
    if validate_wordlist_path(wl_path) or wordlist in wordlist_map:
        cmd.extend(["-w", wl_path])
    else:
        cmd.extend(["-w", wordlist_map["common"]])
    
    # Extensions (dir mode only)
    if mode == "dir" and extensions:
        safe_ext = sanitize_input(extensions, allow_chars="a-zA-Z0-9,")
        if safe_ext:
            cmd.extend(["-x", safe_ext])
    
    # Threads
    threads = max(1, min(50, threads))
    cmd.extend(["-t", str(threads)])
    
    # Status codes (dir mode)
    if mode == "dir":
        safe_codes = sanitize_input(status_codes, allow_chars="0-9,")
        cmd.extend(["-s", safe_codes])
    
    # Quiet progress
    cmd.append("-q")
    
    logger.info("gobuster_scan_started", target=target, mode=mode)
    
    result = await run_command(cmd, timeout=timeout)
    
    formatted = format_generic_output(result["stdout"], "Gobuster")
    output_file = save_output("gobuster", target, result["stdout"])
    
    return f"""
## 🚀 Gobuster {mode.upper()} Enumeration Results

**Target:** {target}
**Mode:** {mode}
**Threads:** {threads}
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

{formatted}
"""


# =============================================================================
# SEARCHSPLOIT - Exploit Database Search
# =============================================================================

@mcp.tool()
async def searchsploit_search(
    search_term: str,
    exact_match: bool = False,
    exclude: Optional[str] = None,
    json_output: bool = False,
) -> str:
    """
    Search for exploits in the Exploit Database using SearchSploit.
    
    Args:
        search_term: Search term (e.g., 'apache 2.4', 'wordpress 5.0', 'CVE-2021-44228')
        exact_match: Only return exact matches
        exclude: Terms to exclude from results (comma-separated)
        json_output: Return raw JSON format
    
    Returns:
        List of matching exploits with paths and descriptions
    """
    
    # Sanitize search term
    safe_term = sanitize_input(search_term, allow_chars="a-zA-Z0-9 ._-")
    if not safe_term or len(safe_term) < 2:
        return "❌ Invalid search term. Please provide at least 2 characters."
    
    # Build command
    cmd = ["searchsploit"]
    
    # Exact match
    if exact_match:
        cmd.append("-e")
    
    # Exclude terms
    if exclude:
        safe_exclude = sanitize_input(exclude, allow_chars="a-zA-Z0-9,_-")
        for term in safe_exclude.split(","):
            if term.strip():
                cmd.extend(["--exclude", term.strip()])
    
    # JSON output
    if json_output:
        cmd.append("-j")
    
    # Search term
    cmd.extend(safe_term.split())
    
    logger.info("searchsploit_search", term=safe_term)
    
    result = await run_command(cmd, timeout=60)
    
    if json_output:
        return result["stdout"]
    
    formatted = format_searchsploit_output(result["stdout"])
    
    return f"""
## 🔓 SearchSploit Exploit Database Results

**Search Term:** {search_term}
**Exact Match:** {'Yes' if exact_match else 'No'}

{formatted}
"""


# =============================================================================
# FFUF - Fast Web Fuzzer
# =============================================================================

@mcp.tool()
async def ffuf_fuzz(
    target: str,
    wordlist: str = "common",
    method: str = "GET",
    headers: Optional[str] = None,
    data: Optional[str] = None,
    filter_code: Optional[str] = None,
    filter_size: Optional[str] = None,
    threads: int = 40,
    timeout: int = 120,
) -> str:
    """
    Fast web fuzzing using FFUF.
    
    Args:
        target: Target URL with FUZZ keyword (e.g., 'http://example.com/FUZZ')
        wordlist: Wordlist name or path ('common', 'big', 'medium')
        method: HTTP method (GET, POST, PUT, etc.)
        headers: Custom headers (format: 'Header1:Value1,Header2:Value2')
        data: POST data with FUZZ keyword (e.g., 'username=FUZZ&password=test')
        filter_code: Filter by status codes (e.g., '404,500' to hide)
        filter_size: Filter by response size (e.g., '1234' to hide)
        threads: Number of concurrent threads (default 40, max 100)
        timeout: Command timeout in seconds (default 600)
    
    Returns:
        Fuzzing results with discovered endpoints and parameters
    """
    
    # Validate URL (must contain FUZZ keyword)
    if "FUZZ" not in target.upper():
        return "❌ Target URL must contain 'FUZZ' keyword as placeholder"
    
    target_info = validate_target(target.replace("FUZZ", "test"), allowed_types=[TargetType.URL])
    if not target_info["valid"]:
        return f"❌ Invalid target URL: {target_info['error']}"
    
    # Build command
    cmd = ["ffuf", "-u", target]
    
    # Wordlist
    wordlist_map = {
        "common": "/usr/share/wordlists/dirb/common.txt",
        "big": "/usr/share/wordlists/dirb/big.txt",
        "medium": "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
    }
    
    wl_path = wordlist_map.get(wordlist.lower(), wordlist)
    cmd.extend(["-w", wl_path])
    
    # Method
    safe_method = method.upper()
    if safe_method in ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]:
        cmd.extend(["-X", safe_method])
    
    # Headers
    if headers:
        for header in headers.split(","):
            if ":" in header:
                cmd.extend(["-H", header.strip()])
    
    # POST data
    if data:
        safe_data = sanitize_input(data, allow_chars="a-zA-Z0-9=&_-FUZZ")
        cmd.extend(["-d", safe_data])
    
    # Filters
    if filter_code:
        safe_fc = sanitize_input(filter_code, allow_chars="0-9,")
        cmd.extend(["-fc", safe_fc])
    
    if filter_size:
        safe_fs = sanitize_input(filter_size, allow_chars="0-9,")
        cmd.extend(["-fs", safe_fs])
    
    # Threads
    threads = max(1, min(100, threads))
    cmd.extend(["-t", str(threads)])
    
    # Output settings
    cmd.extend(["-c", "-v"])  # Colorize and verbose
    
    logger.info("ffuf_fuzz_started", target=target)
    
    result = await run_command(cmd, timeout=timeout)
    
    formatted = format_generic_output(result["stdout"], "FFUF")
    output_file = save_output("ffuf", target, result["stdout"])
    
    return f"""
## ⚡ FFUF Web Fuzzing Results

**Target:** {target}
**Method:** {method}
**Threads:** {threads}
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

{formatted}
"""


# =============================================================================
# SSLSCAN - SSL/TLS Scanner
# =============================================================================

@mcp.tool()
async def sslscan_scan(
    target: str,
    port: int = 443,
    show_certs: bool = True,
    timeout: int = 120,
) -> str:
    """
    Analyze SSL/TLS configuration using SSLScan.
    
    Args:
        target: Target hostname or IP
        port: Target port (default 443)
        show_certs: Show certificate details
        timeout: Command timeout in seconds (default 120)
    
    Returns:
        SSL/TLS configuration analysis with vulnerabilities and recommendations
    """
    
    target_info = validate_target(target, allowed_types=[TargetType.HOSTNAME, TargetType.IP])
    if not target_info["valid"]:
        return f"❌ Invalid target: {target_info['error']}"
    
    # Build command
    cmd = ["sslscan"]
    
    if show_certs:
        cmd.append("--show-certificate")
    
    cmd.append(f"{target_info['sanitized']}:{port}")
    
    logger.info("sslscan_started", target=target, port=port)
    
    result = await run_command(cmd, timeout=timeout)
    
    formatted = format_generic_output(result["stdout"], "SSLScan")
    output_file = save_output("sslscan", target, result["stdout"])
    
    return f"""
## 🔐 SSLScan SSL/TLS Analysis Results

**Target:** {target}:{port}
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

{formatted}
"""


# =============================================================================
# WHATWEB - Web Technology Identifier
# =============================================================================

@mcp.tool()
async def whatweb_scan(
    target: str,
    aggression: int = 1,
    plugins: Optional[str] = None,
    timeout: int = 120,
) -> str:
    """
    Identify web technologies using WhatWeb.
    
    Args:
        target: Target URL or hostname
        aggression: Aggression level 1-4 (1=stealthy, 4=heavy)
        plugins: Specific plugins to use (comma-separated)
        timeout: Command timeout in seconds (default 120)
    
    Returns:
        Identified technologies, frameworks, and server information
    """
    
    target_info = validate_target(target, allowed_types=[TargetType.URL, TargetType.HOSTNAME])
    if not target_info["valid"]:
        return f"❌ Invalid target: {target_info['error']}"
    
    # Build command
    cmd = ["whatweb"]
    
    # Aggression
    aggression = max(1, min(4, aggression))
    cmd.extend(["-a", str(aggression)])
    
    # Plugins
    if plugins:
        safe_plugins = sanitize_input(plugins, allow_chars="a-zA-Z0-9,_-")
        cmd.extend(["-p", safe_plugins])
    
    # Verbose
    cmd.append("-v")
    
    # Target
    cmd.append(target_info["sanitized"])
    
    logger.info("whatweb_scan_started", target=target)
    
    result = await run_command(cmd, timeout=timeout)
    
    formatted = format_generic_output(result["stdout"], "WhatWeb")
    output_file = save_output("whatweb", target, result["stdout"])
    
    return f"""
## 🌐 WhatWeb Technology Identification Results

**Target:** {target}
**Aggression Level:** {aggression}
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

{formatted}
"""


# =============================================================================
# WAFW00F - WAF Detector
# =============================================================================

@mcp.tool()
async def wafw00f_detect(
    target: str,
    list_all: bool = False,
    timeout: int = 60,
) -> str:
    """
    Detect Web Application Firewalls using WAFW00F.
    
    Args:
        target: Target URL
        list_all: Test against all WAF signatures (slower but thorough)
        timeout: Command timeout in seconds (default 60)
    
    Returns:
        Detected WAF information and fingerprinting results
    """
    
    target_info = validate_target(target, allowed_types=[TargetType.URL])
    if not target_info["valid"]:
        return f"❌ Invalid target: {target_info['error']}"
    
    cmd = ["wafw00f", target_info["sanitized"]]
    
    if list_all:
        cmd.append("-a")
    
    logger.info("wafw00f_started", target=target)
    
    result = await run_command(cmd, timeout=timeout)
    
    formatted = format_generic_output(result["stdout"], "WAFW00F")
    
    return f"""
## 🛡️ WAFW00F WAF Detection Results

**Target:** {target}
**Duration:** {result['duration_seconds']}s

{formatted}
"""


# =============================================================================
# NUCLEI - Vulnerability Scanner
# =============================================================================

@mcp.tool()
async def nuclei_scan(
    target: str,
    templates: Optional[str] = None,
    severity: Optional[str] = None,
    tags: Optional[str] = None,
    rate_limit: int = 150,
    timeout: int = 120,
) -> str:
    """
    Run Nuclei vulnerability scanner with templates.
    
    Args:
        target: Target URL or file with targets
        templates: Specific templates or template directories
        severity: Filter by severity (info, low, medium, high, critical)
        tags: Filter by tags (e.g., 'cve,oast,xss')
        rate_limit: Requests per second (default 150)
        timeout: Command timeout in seconds (default 600)
    
    Returns:
        Vulnerability findings based on nuclei templates
    """
    
    target_info = validate_target(target, allowed_types=[TargetType.URL])
    if not target_info["valid"]:
        return f"❌ Invalid target: {target_info['error']}"
    
    cmd = ["nuclei", "-u", target_info["sanitized"]]
    
    # Templates
    if templates:
        safe_templates = sanitize_input(templates, allow_chars="a-zA-Z0-9,/_-")
        cmd.extend(["-t", safe_templates])
    
    # Severity
    if severity:
        allowed_sev = ["info", "low", "medium", "high", "critical"]
        safe_sev = [s for s in severity.lower().split(",") if s in allowed_sev]
        if safe_sev:
            cmd.extend(["-s", ",".join(safe_sev)])
    
    # Tags
    if tags:
        safe_tags = sanitize_input(tags, allow_chars="a-zA-Z0-9,_-")
        cmd.extend(["-tags", safe_tags])
    
    # Rate limit
    rate_limit = max(1, min(1000, rate_limit))
    cmd.extend(["-rl", str(rate_limit)])
    
    # Silent/minimal output
    cmd.append("-silent")
    
    logger.info("nuclei_scan_started", target=target)

    result = await run_command(cmd, timeout=timeout)

    if not result["success"] and result.get("error"):
        return f"❌ Nuclei scan failed: {result['error']}"

    formatted = format_generic_output(result["stdout"], "Nuclei")
    output_file = save_output("nuclei", target, result["stdout"]) if result["stdout"] else "N/A"

    return f"""
## ☢️ Nuclei Vulnerability Scan Results

**Target:** {target}
**Severity Filter:** {severity or 'All'}
**Rate Limit:** {rate_limit} req/s
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

{formatted}
"""


# =============================================================================
# Resource Endpoints (MCP Resources)
# =============================================================================

@mcp.resource("tools://list")
async def list_tools() -> str:
    """List all available security tools and their capabilities."""
    
    return """
# 🛠️ Available Kali MCP Security Tools

## Network Scanning
- **nmap_scan**: Port scanning, service detection, OS fingerprinting, vulnerability scripts
- **sslscan_scan**: SSL/TLS configuration analysis

## Web Vulnerability Scanning
- **nikto_scan**: Web server vulnerability scanner
- **nuclei_scan**: Template-based vulnerability scanner
- **sqlmap_scan**: SQL injection detection and exploitation
- **wpscan_scan**: WordPress security scanner

## Directory & File Discovery
- **dirb_scan**: Directory brute-forcing
- **gobuster_scan**: Fast directory/DNS/vhost enumeration
- **ffuf_fuzz**: Fast web fuzzer for endpoints and parameters

## Information Gathering
- **whatweb_scan**: Web technology identification
- **wafw00f_detect**: WAF detection
- **searchsploit_search**: Exploit database search

## Usage Tips
1. Always start with reconnaissance (whatweb, wafw00f)
2. Run directory enumeration early (gobuster, dirb)
3. Use nuclei for broad vulnerability scanning
4. Target specific vulnerabilities with sqlmap, nikto
5. Check SSL/TLS configuration with sslscan

## Notes
- All tools run as non-root with network capabilities
- Output is automatically saved to /app/outputs
- Use reasonable timeouts for large scans
"""


@mcp.resource("wordlists://available")
async def list_wordlists() -> str:
    """List available wordlists for scanning."""
    
    result = await run_command(
        ["find", "/usr/share/wordlists", "-type", "f", "-name", "*.txt"],
        timeout=30,
    )
    
    return f"""
# 📚 Available Wordlists

## Quick Reference
- **common**: /usr/share/dirb/wordlists/common.txt (General purpose)
- **big**: /usr/share/dirb/wordlists/big.txt (Comprehensive)
- **medium**: /usr/share/dirbuster/directory-list-2.3-medium.txt

## All Available Wordlists
{result['stdout']}
"""


# =============================================================================
# Pentest Skills (Prompts) - Registered Directly
# =============================================================================

@mcp.prompt()
def quick_recon(target: str) -> str:
    """
    Fast reconnaissance scan - 15-minute assessment.

    Args:
        target: Target URL or IP address
    """
    return f"""
# ⚡ Quick Reconnaissance Scan

**Target:** {target}

## Execute these scans:

### Step 1: Technology Stack
```
whatweb_scan(target="{target}", aggression=1)
```

### Step 2: WAF Detection
```
wafw00f_detect(target="{target}")
```

### Step 3: Quick Port Scan
```
nmap_scan(target="{target}", ports="top100", scan_type="version", timing=4)
```

### Step 4: Directory Discovery
```
gobuster_scan(target="{target}", mode="dir", wordlist="common", threads=30)
```

### Step 5: SSL Check (if HTTPS)
```
sslscan_scan(target="{target}", port=443)
```
"""


@mcp.prompt()
def api_security_test(
    target: str,
    api_type: str = "REST",
    auth_method: str = "unknown",
) -> str:
    """
    API Security Testing methodology.

    Args:
        target: Base API URL (e.g., 'https://api.example.com/v1')
        api_type: API type - 'REST', 'GraphQL'
        auth_method: Authentication method - 'jwt', 'oauth', 'api_key', 'unknown'
    """
    domain = target.replace('https://', '').replace('http://', '').split('/')[0]

    return f"""
# 🔐 API Security Testing

**Target:** {target}
**API Type:** {api_type}
**Auth Method:** {auth_method}

## Phase 1: Discovery
```
# Find documentation
curl_request(url="{target}/swagger.json", method="GET")
curl_request(url="{target}/openapi.json", method="GET")

# Endpoint discovery
gobuster_scan(target="{target}", mode="dir", wordlist="common", extensions="json")
arjun_discover(target="{target}", method="GET")
```

## Phase 2: Authentication Testing
```
# Test without auth
curl_request(url="{target}/users", method="GET")

# Test with invalid token
curl_request(url="{target}/users", method="GET", headers="Authorization:Bearer invalid")
```

## Phase 3: Authorization (BOLA/IDOR)
```
curl_request(url="{target}/users/1", method="GET")
curl_request(url="{target}/users/2", method="GET")
```

## Phase 4: Injection Testing
```
sqlmap_scan(target_url="{target}/users?id=1", level=2, risk=2)
nuclei_scan(target="{target}", tags="api")
```

## Phase 5: Rate Limiting
```
ffuf_fuzz(target="{target}/login", method="POST", wordlist="small", threads=10)
```
"""


@mcp.prompt()
def web_pentest(
    target: str,
    scope: str = "full",
) -> str:
    """
    Web Application Penetration Test methodology.

    Args:
        target: Target URL or domain
        scope: Testing scope - 'full', 'limited'
    """
    domain = target.replace('https://', '').replace('http://', '').split('/')[0]

    return f"""
# 🎯 Web Penetration Test

**Target:** {target}
**Scope:** {scope}

## Phase 1: Reconnaissance
```
whatweb_scan(target="{target}", aggression=1)
wafw00f_detect(target="{target}")
dnsrecon_scan(domain="{domain}", scan_type="std")
amass_enum(domain="{domain}", passive=True)
```

## Phase 2: Scanning
```
nmap_scan(target="{domain}", ports="top1000", scan_type="version")
sslscan_scan(target="{domain}", port=443)
gobuster_scan(target="{target}", mode="dir", wordlist="common")
nikto_scan(target="{target}")
```

## Phase 3: Vulnerability Detection
```
nuclei_scan(target="{target}", severity="medium,high,critical")
sqlmap_scan(target_url="{target}?id=1", level=2, risk=2)
```

## Phase 4: CMS Detection
```
wpscan_scan(target="{target}", enumerate="vp,vt,u")
```
"""


@mcp.prompt()
def network_scan(
    target_range: str,
) -> str:
    """
    Network Infrastructure Scan methodology.

    Args:
        target_range: Target IP range (e.g., '192.168.1.0/24')
    """
    return f"""
# 🌐 Network Scan

**Target Range:** {target_range}

## Phase 1: Host Discovery
```
nmap_scan(target="{target_range}", scan_type="default", timing=4)
```

## Phase 2: Port Scanning
```
nmap_scan(target="{target_range}", ports="top1000", scan_type="version")
```

## Phase 3: Vulnerability Scan
```
nmap_scan(target="{target_range}", scan_type="vuln", scripts="vuln")
```

## Phase 4: Service Enumeration
```
searchsploit_search(search_term="<service> <version>")
```
"""


# =============================================================================
# Application Entry Point
# =============================================================================

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Kali MCP Server")
    parser.add_argument("--stdio", action="store_true", help="Force stdio mode (for Claude Desktop)")
    args = parser.parse_args()

    # Check if we should run in HTTP/SSE mode (for Docker)
    mcp_host = os.environ.get("MCP_HOST")
    mcp_port = os.environ.get("MCP_PORT")

    if mcp_host and mcp_port and not args.stdio:
        # Run in HTTP/SSE mode for Docker deployment
        import uvicorn
        uvicorn.run(
            mcp.http_app(),
            host=mcp_host,
            port=int(mcp_port),
            log_level="info",
        )
    else:
        # Run in stdio mode for Claude Desktop
        mcp.run()
