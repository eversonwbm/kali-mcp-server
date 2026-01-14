"""
=============================================================================
Kali MCP Server - Output Formatters
=============================================================================
Format raw tool output into clean, readable results
=============================================================================
"""

import re
from typing import Optional


def format_nmap_output(raw_output: str) -> str:
    """
    Format Nmap scan output into a clean, readable format.
    """
    
    if not raw_output:
        return "No output received from scan."
    
    lines = raw_output.split('\n')
    sections = {
        "hosts": [],
        "ports": [],
        "scripts": [],
        "os": [],
        "summary": [],
    }
    
    current_host = None
    in_script_output = False
    script_buffer = []
    
    for line in lines:
        line = line.strip()
        
        # Skip empty lines
        if not line:
            continue
        
        # Host discovery
        if "Nmap scan report for" in line:
            current_host = line.replace("Nmap scan report for", "").strip()
            sections["hosts"].append(f"🎯 **Host:** {current_host}")
            continue
        
        # Port information
        port_match = re.match(r'^(\d+)/(tcp|udp)\s+(\w+)\s+(.*)$', line)
        if port_match:
            port, proto, state, service = port_match.groups()
            if state.lower() == "open":
                emoji = "🟢"
            elif state.lower() == "filtered":
                emoji = "🟡"
            else:
                emoji = "🔴"
            
            sections["ports"].append(
                f"{emoji} **{port}/{proto}** - {state} - {service}"
            )
            continue
        
        # OS Detection
        if "OS:" in line or "Running:" in line or "OS details:" in line:
            sections["os"].append(f"💻 {line}")
            continue
        
        # Script output
        if line.startswith("|"):
            script_line = line.lstrip("|").strip()
            if script_line.endswith(":"):
                if script_buffer:
                    sections["scripts"].append("\n".join(script_buffer))
                script_buffer = [f"📜 **{script_line}**"]
            else:
                script_buffer.append(f"   {script_line}")
            continue
        
        # Summary lines
        if any(keyword in line.lower() for keyword in ["hosts up", "scanned", "completed"]):
            sections["summary"].append(line)
    
    # Flush remaining script buffer
    if script_buffer:
        sections["scripts"].append("\n".join(script_buffer))
    
    # Build formatted output
    output_parts = []
    
    if sections["hosts"]:
        output_parts.append("### Discovered Hosts")
        output_parts.extend(sections["hosts"])
        output_parts.append("")
    
    if sections["ports"]:
        output_parts.append("### Open Ports & Services")
        output_parts.extend(sections["ports"])
        output_parts.append("")
    
    if sections["os"]:
        output_parts.append("### OS Detection")
        output_parts.extend(sections["os"])
        output_parts.append("")
    
    if sections["scripts"]:
        output_parts.append("### Script Results")
        output_parts.extend(sections["scripts"])
        output_parts.append("")
    
    if sections["summary"]:
        output_parts.append("### Summary")
        output_parts.extend(sections["summary"])
    
    return "\n".join(output_parts) if output_parts else raw_output


def format_nikto_output(raw_output: str) -> str:
    """
    Format Nikto scan output into a clean, readable format.
    """
    
    if not raw_output:
        return "No output received from scan."
    
    lines = raw_output.split('\n')
    findings = {
        "info": [],
        "vulnerabilities": [],
        "interesting": [],
        "errors": [],
    }
    
    for line in lines:
        line = line.strip()
        
        if not line or line.startswith('-'):
            continue
        
        # Server info
        if "+ Server:" in line:
            findings["info"].append(f"🖥️ {line.replace('+', '').strip()}")
            continue
        
        # Target info
        if "+ Target" in line:
            findings["info"].append(f"🎯 {line.replace('+', '').strip()}")
            continue
        
        # OSVDB findings (vulnerabilities)
        if "OSVDB" in line or "CVE" in line:
            findings["vulnerabilities"].append(f"🔴 {line.replace('+', '').strip()}")
            continue
        
        # Interesting findings
        if line.startswith('+'):
            clean_line = line.lstrip('+ ')
            if any(keyword in clean_line.lower() for keyword in 
                   ['found', 'disclosed', 'allowed', 'detected', 'vulnerable']):
                findings["interesting"].append(f"🟡 {clean_line}")
            else:
                findings["info"].append(f"ℹ️ {clean_line}")
            continue
        
        # Errors
        if "ERROR" in line.upper():
            findings["errors"].append(f"❌ {line}")
    
    # Build formatted output
    output_parts = []
    
    if findings["info"]:
        output_parts.append("### Server Information")
        output_parts.extend(findings["info"])
        output_parts.append("")
    
    if findings["vulnerabilities"]:
        output_parts.append("### ⚠️ Vulnerabilities Found")
        output_parts.extend(findings["vulnerabilities"])
        output_parts.append("")
    
    if findings["interesting"]:
        output_parts.append("### Interesting Findings")
        output_parts.extend(findings["interesting"])
        output_parts.append("")
    
    if findings["errors"]:
        output_parts.append("### Errors")
        output_parts.extend(findings["errors"])
    
    if not any(findings.values()):
        return raw_output
    
    return "\n".join(output_parts)


def format_sqlmap_output(raw_output: str) -> str:
    """
    Format SQLMap output into a clean, readable format.
    """
    
    if not raw_output:
        return "No output received from scan."
    
    lines = raw_output.split('\n')
    results = {
        "injectable": [],
        "dbms": [],
        "payloads": [],
        "data": [],
        "info": [],
    }
    
    for line in lines:
        line = line.strip()
        
        if not line:
            continue
        
        # Remove ANSI codes
        line = re.sub(r'\x1b\[[0-9;]*m', '', line)
        
        # Injectable parameters
        if "injectable" in line.lower():
            results["injectable"].append(f"💉 {line}")
            continue
        
        # DBMS identification
        if "back-end DBMS" in line.lower() or "DBMS:" in line:
            results["dbms"].append(f"🗄️ {line}")
            continue
        
        # Payloads
        if "Payload:" in line or "payload" in line.lower():
            results["payloads"].append(f"📦 {line}")
            continue
        
        # Database/Table/Data
        if any(keyword in line for keyword in ['Database:', 'Table:', '[*]', 'available databases']):
            results["data"].append(f"📊 {line}")
            continue
        
        # Info messages
        if line.startswith('['):
            if '[!]' in line or '[WARNING]' in line:
                results["info"].append(f"⚠️ {line}")
            elif '[+]' in line:
                results["info"].append(f"✅ {line}")
            elif '[*]' in line:
                results["info"].append(f"ℹ️ {line}")
    
    # Build formatted output
    output_parts = []
    
    if results["injectable"]:
        output_parts.append("### 🎯 Injectable Parameters")
        output_parts.extend(results["injectable"])
        output_parts.append("")
    
    if results["dbms"]:
        output_parts.append("### Database Information")
        output_parts.extend(results["dbms"])
        output_parts.append("")
    
    if results["payloads"]:
        output_parts.append("### Successful Payloads")
        output_parts.extend(results["payloads"][:10])  # Limit to 10
        if len(results["payloads"]) > 10:
            output_parts.append(f"... and {len(results['payloads']) - 10} more")
        output_parts.append("")
    
    if results["data"]:
        output_parts.append("### Extracted Data")
        output_parts.extend(results["data"][:50])  # Limit output
        output_parts.append("")
    
    if results["info"]:
        output_parts.append("### Scan Progress")
        output_parts.extend(results["info"][-20:])  # Last 20 info messages
    
    if not any(results.values()):
        # Check for common "not vulnerable" messages
        if "not injectable" in raw_output.lower() or "all tested parameters do not appear" in raw_output.lower():
            return "### ✅ Results\n\n**No SQL injection vulnerabilities detected** in the tested parameters.\n\nConsider:\n- Testing with higher level (--level=3-5)\n- Testing with higher risk (--risk=2-3)\n- Testing different injection techniques\n- Checking for WAF/filter bypass"
        return raw_output
    
    return "\n".join(output_parts)


def format_wpscan_output(raw_output: str) -> str:
    """
    Format WPScan output into a clean, readable format.
    """
    
    if not raw_output:
        return "No output received from scan."
    
    lines = raw_output.split('\n')
    results = {
        "wordpress": [],
        "theme": [],
        "plugins": [],
        "vulnerabilities": [],
        "users": [],
        "info": [],
    }
    
    current_section = None
    
    for line in lines:
        line = line.strip()
        
        # Remove ANSI codes
        line = re.sub(r'\x1b\[[0-9;]*m', '', line)
        
        if not line:
            continue
        
        # WordPress version
        if "WordPress version" in line or "WordPress" in line and "identified" in line:
            results["wordpress"].append(f"📘 {line}")
            continue
        
        # Theme detection
        if "theme" in line.lower() and ("detected" in line.lower() or ":" in line):
            results["theme"].append(f"🎨 {line}")
            continue
        
        # Plugins
        if "plugin" in line.lower():
            results["plugins"].append(f"🔌 {line}")
            continue
        
        # Vulnerabilities
        if any(keyword in line.lower() for keyword in ['vulnerability', 'vulnerable', 'CVE-', 'exploit']):
            results["vulnerabilities"].append(f"🔴 {line}")
            continue
        
        # Users
        if "user" in line.lower() and ("found" in line.lower() or ":" in line):
            results["users"].append(f"👤 {line}")
            continue
        
        # General info with markers
        if line.startswith('['):
            if '[!]' in line:
                results["vulnerabilities"].append(f"⚠️ {line}")
            elif '[+]' in line:
                results["info"].append(f"✅ {line}")
            elif '[i]' in line:
                results["info"].append(f"ℹ️ {line}")
    
    # Build formatted output
    output_parts = []
    
    if results["wordpress"]:
        output_parts.append("### WordPress Core")
        output_parts.extend(results["wordpress"])
        output_parts.append("")
    
    if results["vulnerabilities"]:
        output_parts.append("### ⚠️ Vulnerabilities")
        output_parts.extend(results["vulnerabilities"])
        output_parts.append("")
    
    if results["theme"]:
        output_parts.append("### Theme")
        output_parts.extend(results["theme"])
        output_parts.append("")
    
    if results["plugins"]:
        output_parts.append("### Plugins")
        output_parts.extend(results["plugins"][:20])  # Limit
        output_parts.append("")
    
    if results["users"]:
        output_parts.append("### Enumerated Users")
        output_parts.extend(results["users"])
        output_parts.append("")
    
    if results["info"]:
        output_parts.append("### Additional Information")
        output_parts.extend(results["info"][-15:])
    
    if not any(results.values()):
        return raw_output
    
    return "\n".join(output_parts)


def format_dirb_output(raw_output: str) -> str:
    """
    Format DIRB output into a clean, readable format.
    """
    
    if not raw_output:
        return "No output received from scan."
    
    lines = raw_output.split('\n')
    results = {
        "directories": [],
        "files": [],
        "redirects": [],
        "info": [],
    }
    
    for line in lines:
        line = line.strip()
        
        if not line:
            continue
        
        # Found items
        if "CODE:" in line:
            # Parse: + http://... (CODE:200|SIZE:1234)
            match = re.search(r'\+\s+(https?://\S+)\s+\(CODE:(\d+)\|SIZE:(\d+)\)', line)
            if match:
                url, code, size = match.groups()
                code = int(code)
                
                if code == 200:
                    emoji = "✅"
                    if url.endswith('/'):
                        results["directories"].append(f"{emoji} [{code}] {url} ({size} bytes)")
                    else:
                        results["files"].append(f"{emoji} [{code}] {url} ({size} bytes)")
                elif code in [301, 302, 307, 308]:
                    results["redirects"].append(f"↪️ [{code}] {url}")
                elif code == 403:
                    results["directories"].append(f"🔒 [{code}] {url} (Forbidden)")
                continue
        
        # URL or directory found
        if line.startswith('+') or line.startswith('==>'):
            clean = line.lstrip('+ =>')
            if 'DIRECTORY' in line:
                results["directories"].append(f"📁 {clean}")
            else:
                results["files"].append(f"📄 {clean}")
            continue
        
        # Info
        if "START_TIME" in line or "END_TIME" in line or "DOWNLOADED" in line:
            results["info"].append(line)
    
    # Build formatted output
    output_parts = []
    
    total_found = len(results["directories"]) + len(results["files"]) + len(results["redirects"])
    output_parts.append(f"### Summary: {total_found} items found\n")
    
    if results["directories"]:
        output_parts.append("### 📁 Directories")
        output_parts.extend(sorted(set(results["directories"]))[:50])
        output_parts.append("")
    
    if results["files"]:
        output_parts.append("### 📄 Files")
        output_parts.extend(sorted(set(results["files"]))[:50])
        output_parts.append("")
    
    if results["redirects"]:
        output_parts.append("### ↪️ Redirects")
        output_parts.extend(sorted(set(results["redirects"]))[:20])
        output_parts.append("")
    
    if not total_found:
        return "### Results\n\nNo directories or files discovered.\n\nConsider:\n- Using a larger wordlist (big.txt)\n- Adding file extensions (-X php,html,txt)\n- Checking for WAF blocking"
    
    return "\n".join(output_parts)


def format_searchsploit_output(raw_output: str) -> str:
    """
    Format SearchSploit output into a clean, readable format.
    """
    
    if not raw_output:
        return "No output received."
    
    # Check for no results
    if "No Results" in raw_output:
        return "### Results\n\n**No exploits found** matching the search criteria.\n\nTry:\n- Broader search terms\n- Different product versions\n- Checking for CVE numbers"
    
    lines = raw_output.split('\n')
    exploits = []
    
    # Parse table-like output
    for line in lines:
        line = line.strip()
        
        # Skip separator lines and headers
        if not line or line.startswith('-') or line.startswith('='):
            continue
        if 'Exploit Title' in line or 'Path' in line:
            continue
        if 'Shellcodes' in line:
            continue
        
        # Parse exploit entries (usually pipe-separated or space-aligned)
        if '|' in line:
            parts = [p.strip() for p in line.split('|')]
            if len(parts) >= 2:
                title = parts[0]
                path = parts[-1]
                
                # Categorize by type
                if 'dos/' in path.lower():
                    emoji = "💥"
                    category = "DoS"
                elif 'remote/' in path.lower():
                    emoji = "🌐"
                    category = "Remote"
                elif 'local/' in path.lower():
                    emoji = "💻"
                    category = "Local"
                elif 'webapps/' in path.lower():
                    emoji = "🕸️"
                    category = "WebApp"
                elif 'shellcode' in path.lower():
                    emoji = "🐚"
                    category = "Shellcode"
                else:
                    emoji = "📜"
                    category = "Other"
                
                exploits.append(f"{emoji} **[{category}]** {title}\n   📂 `{path}`")
    
    # Build formatted output
    if not exploits:
        return raw_output
    
    output_parts = [f"### Found {len(exploits)} Exploit(s)\n"]
    output_parts.extend(exploits[:30])  # Limit to 30
    
    if len(exploits) > 30:
        output_parts.append(f"\n... and {len(exploits) - 30} more results")
    
    output_parts.append("\n### Usage")
    output_parts.append("```bash")
    output_parts.append("# View exploit details:")
    output_parts.append("searchsploit -x <path>")
    output_parts.append("")
    output_parts.append("# Copy exploit to current directory:")
    output_parts.append("searchsploit -m <path>")
    output_parts.append("```")
    
    return "\n".join(output_parts)


def format_generic_output(raw_output: str, tool_name: str = "Tool") -> str:
    """
    Generic formatter for tools without specific formatting.
    Cleans up ANSI codes and structures the output.
    """
    
    if not raw_output:
        return f"No output received from {tool_name}."
    
    # Remove ANSI escape codes
    clean = re.sub(r'\x1b\[[0-9;]*m', '', raw_output)
    
    # Remove excessive blank lines
    clean = re.sub(r'\n{3,}', '\n\n', clean)
    
    lines = clean.split('\n')
    
    # Highlight interesting findings
    formatted_lines = []
    for line in lines:
        line = line.strip()
        if not line:
            formatted_lines.append("")
            continue
        
        # Highlight based on content
        lower_line = line.lower()
        
        if any(keyword in lower_line for keyword in ['found', 'discovered', 'detected', 'vulnerable']):
            formatted_lines.append(f"✅ {line}")
        elif any(keyword in lower_line for keyword in ['error', 'failed', 'denied']):
            formatted_lines.append(f"❌ {line}")
        elif any(keyword in lower_line for keyword in ['warning', 'caution']):
            formatted_lines.append(f"⚠️ {line}")
        elif line.startswith('[+]') or line.startswith('(+)'):
            formatted_lines.append(f"✅ {line[3:].strip()}")
        elif line.startswith('[-]') or line.startswith('(-)'):
            formatted_lines.append(f"❌ {line[3:].strip()}")
        elif line.startswith('[!]'):
            formatted_lines.append(f"⚠️ {line[3:].strip()}")
        elif line.startswith('[*]') or line.startswith('(*)'):
            formatted_lines.append(f"ℹ️ {line[3:].strip()}")
        else:
            formatted_lines.append(line)
    
    return '\n'.join(formatted_lines)


def truncate_output(output: str, max_lines: int = 200, max_chars: int = 50000) -> str:
    """
    Truncate output to reasonable size for display.
    """
    
    lines = output.split('\n')
    
    if len(lines) > max_lines:
        truncated = lines[:max_lines]
        truncated.append(f"\n... (truncated {len(lines) - max_lines} lines)")
        output = '\n'.join(truncated)
    
    if len(output) > max_chars:
        output = output[:max_chars] + f"\n... (truncated {len(output) - max_chars} characters)"
    
    return output
