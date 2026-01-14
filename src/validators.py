"""
=============================================================================
Kali MCP Server - Input Validators
=============================================================================
Comprehensive input validation and sanitization for security tools
=============================================================================
"""

import re
import ipaddress
from enum import Enum
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse


class TargetType(Enum):
    """Supported target types for validation."""
    IP = "ip"
    CIDR = "cidr"
    HOSTNAME = "hostname"
    URL = "url"


# =============================================================================
# Dangerous Patterns (Security Blacklist)
# =============================================================================

DANGEROUS_PATTERNS = [
    # Command injection
    r"[;&|`$]",
    r"\$\(",
    r"\$\{",
    r">\s*[/\w]",
    r"<\s*[/\w]",
    r"\|\|",
    r"&&",
    # Path traversal
    r"\.\./",
    r"\.\.\\",
    r"%2e%2e",
    r"%252e",
    # Null bytes
    r"%00",
    r"\x00",
    # Newlines (command splitting)
    r"\n",
    r"\r",
    r"%0a",
    r"%0d",
]

DANGEROUS_REGEX = re.compile("|".join(DANGEROUS_PATTERNS), re.IGNORECASE)


# =============================================================================
# Target Validation
# =============================================================================

def validate_ip(ip_string: str) -> bool:
    """Validate an IP address (IPv4 or IPv6)."""
    try:
        ipaddress.ip_address(ip_string)
        return True
    except ValueError:
        return False


def validate_cidr(cidr_string: str) -> bool:
    """Validate a CIDR network range."""
    try:
        network = ipaddress.ip_network(cidr_string, strict=False)
        # Limit network size to prevent abuse
        if network.num_addresses > 65536:  # Max /16 for IPv4
            return False
        return True
    except ValueError:
        return False


def validate_hostname(hostname: str) -> bool:
    """Validate a hostname/domain name."""
    if not hostname or len(hostname) > 253:
        return False
    
    # Remove trailing dot if present
    if hostname.endswith('.'):
        hostname = hostname[:-1]
    
    # Check for dangerous patterns
    if DANGEROUS_REGEX.search(hostname):
        return False
    
    # Hostname regex pattern
    hostname_pattern = re.compile(
        r'^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$'
    )
    
    labels = hostname.split('.')
    if not labels:
        return False
    
    # All labels must be valid
    return all(hostname_pattern.match(label) for label in labels)


def validate_url(url_string: str) -> bool:
    """Validate a URL."""
    try:
        parsed = urlparse(url_string)
        
        # Must have scheme and netloc
        if not parsed.scheme or not parsed.netloc:
            return False
        
        # Only allow http/https
        if parsed.scheme.lower() not in ['http', 'https']:
            return False
        
        # Check for dangerous patterns in the URL
        if DANGEROUS_REGEX.search(url_string):
            return False
        
        # Validate the hostname part
        hostname = parsed.netloc.split(':')[0]  # Remove port if present
        hostname = hostname.split('@')[-1]  # Remove credentials if present
        
        return validate_hostname(hostname) or validate_ip(hostname)
        
    except Exception:
        return False


def validate_target(
    target: str,
    allowed_types: Optional[list[TargetType]] = None,
) -> dict:
    """
    Validate and classify a target string.
    
    Returns:
        dict with keys: valid, type, sanitized, error
    """
    
    if not target or not isinstance(target, str):
        return {
            "valid": False,
            "error": "Target is empty or invalid type",
        }
    
    target = target.strip()
    
    # Check for dangerous patterns first
    if DANGEROUS_REGEX.search(target):
        return {
            "valid": False,
            "error": "Target contains potentially dangerous characters",
        }
    
    # Length check
    if len(target) > 2048:
        return {
            "valid": False,
            "error": "Target string too long (max 2048 characters)",
        }
    
    allowed_types = allowed_types or list(TargetType)
    
    # Try to identify target type
    detected_type = None
    sanitized = target
    
    # Check if it's a URL
    if target.startswith(('http://', 'https://')):
        if validate_url(target):
            detected_type = TargetType.URL
            sanitized = target
    
    # Check if it's a CIDR
    elif '/' in target:
        if validate_cidr(target):
            detected_type = TargetType.CIDR
            sanitized = target
    
    # Check if it's an IP
    elif validate_ip(target):
        detected_type = TargetType.IP
        sanitized = target
    
    # Check if it's a hostname
    elif validate_hostname(target):
        detected_type = TargetType.HOSTNAME
        sanitized = target.lower()
    
    # Validation result
    if detected_type is None:
        return {
            "valid": False,
            "error": f"Could not identify target type. Expected: {', '.join(t.value for t in allowed_types)}",
        }
    
    if detected_type not in allowed_types:
        return {
            "valid": False,
            "error": f"Target type '{detected_type.value}' not allowed. Expected: {', '.join(t.value for t in allowed_types)}",
        }
    
    return {
        "valid": True,
        "type": detected_type,
        "sanitized": sanitized,
        "original": target,
    }


# =============================================================================
# Port Validation
# =============================================================================

def validate_port(port: int) -> bool:
    """Validate a single port number."""
    return isinstance(port, int) and 1 <= port <= 65535


def validate_port_range(port_spec: str) -> bool:
    """
    Validate a port specification string.
    
    Valid formats:
    - Single port: "80"
    - Port list: "80,443,8080"
    - Port range: "1-1000"
    - Combined: "22,80,443,8000-9000"
    """
    
    if not port_spec or not isinstance(port_spec, str):
        return False
    
    # Check for dangerous patterns
    if DANGEROUS_REGEX.search(port_spec):
        return False
    
    # Remove whitespace
    port_spec = port_spec.strip().replace(' ', '')
    
    # Validate characters
    if not re.match(r'^[\d,\-]+$', port_spec):
        return False
    
    # Parse and validate
    parts = port_spec.split(',')
    
    for part in parts:
        if '-' in part:
            # Range
            try:
                start, end = part.split('-', 1)
                start_port = int(start)
                end_port = int(end)
                
                if not (validate_port(start_port) and validate_port(end_port)):
                    return False
                if start_port > end_port:
                    return False
                # Limit range size
                if end_port - start_port > 10000:
                    return False
                    
            except (ValueError, TypeError):
                return False
        else:
            # Single port
            try:
                if not validate_port(int(part)):
                    return False
            except (ValueError, TypeError):
                return False
    
    return True


# =============================================================================
# Path Validation
# =============================================================================

ALLOWED_WORDLIST_DIRS = [
    "/usr/share/wordlists",
    "/usr/share/dirb",
    "/usr/share/dirbuster",
    "/usr/share/seclists",
    "/app/wordlists",
]


def validate_wordlist_path(path: str) -> bool:
    """
    Validate a wordlist path.
    Must be in allowed directories and be a readable file.
    """
    
    if not path or not isinstance(path, str):
        return False
    
    # Check for dangerous patterns
    if DANGEROUS_REGEX.search(path):
        return False
    
    try:
        # Resolve path to prevent traversal
        resolved = Path(path).resolve()
        
        # Check if in allowed directory
        in_allowed = any(
            str(resolved).startswith(allowed_dir)
            for allowed_dir in ALLOWED_WORDLIST_DIRS
        )
        
        if not in_allowed:
            return False
        
        # Check if file exists and is readable
        if resolved.is_file():
            return True
        
        # Allow directory for some tools
        if resolved.is_dir():
            return True
            
        return False
        
    except Exception:
        return False


# =============================================================================
# General Input Sanitization
# =============================================================================

def sanitize_input(
    value: str,
    allow_chars: str = "a-zA-Z0-9",
    max_length: int = 500,
    replacement: str = "",
) -> str:
    """
    Sanitize user input by removing dangerous characters.
    
    Args:
        value: Input string to sanitize
        allow_chars: Regex character class of allowed characters
        max_length: Maximum length of output
        replacement: Character to replace invalid chars with
    
    Returns:
        Sanitized string
    """
    
    if not value or not isinstance(value, str):
        return ""
    
    # First check for dangerous patterns
    if DANGEROUS_REGEX.search(value):
        # Remove dangerous patterns entirely
        value = DANGEROUS_REGEX.sub("", value)
    
    # Build regex for allowed characters
    pattern = f"[^{allow_chars}]"
    sanitized = re.sub(pattern, replacement, value)
    
    # Truncate to max length
    return sanitized[:max_length].strip()


def sanitize_filename(filename: str) -> str:
    """Sanitize a filename to be safe for filesystem use."""
    
    if not filename:
        return "output"
    
    # Remove path components
    filename = Path(filename).name
    
    # Remove dangerous characters
    sanitized = re.sub(r'[^\w\-.]', '_', filename)
    
    # Remove multiple underscores/dots
    sanitized = re.sub(r'[_.]+', lambda m: m.group()[0], sanitized)
    
    # Ensure it doesn't start with dot or dash
    sanitized = sanitized.lstrip('.-')
    
    # Limit length
    if len(sanitized) > 200:
        name, ext = Path(sanitized).stem, Path(sanitized).suffix
        sanitized = name[:200-len(ext)] + ext
    
    return sanitized or "output"


# =============================================================================
# Parameter Validation Helpers
# =============================================================================

def validate_timing_template(timing: int) -> int:
    """Validate and constrain nmap timing template."""
    return max(0, min(5, int(timing)))


def validate_threads(threads: int, max_threads: int = 50) -> int:
    """Validate and constrain thread count."""
    return max(1, min(max_threads, int(threads)))


def validate_timeout(timeout: int, max_timeout: int = 3600) -> int:
    """Validate and constrain timeout value."""
    return max(10, min(max_timeout, int(timeout)))


def validate_level(level: int, min_val: int = 1, max_val: int = 5) -> int:
    """Validate and constrain level parameter."""
    return max(min_val, min(max_val, int(level)))
