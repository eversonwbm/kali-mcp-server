"""
=============================================================================
Kali MCP Server - Web Analysis Tools
=============================================================================
Tools for web content analysis, replacing Chrome browser interaction
=============================================================================
"""

import asyncio
import re
import json
from typing import Optional, Any
from urllib.parse import urljoin, urlparse
from datetime import datetime
from pathlib import Path

import httpx
from bs4 import BeautifulSoup

from src.validators import validate_target, TargetType, sanitize_input


def register_web_tools(mcp):
    """Register all web analysis tools with the MCP server."""

    # Register each tool with decorators
    mcp.tool()(web_fetch)
    mcp.tool()(endpoint_extractor)
    mcp.tool()(response_analyzer)
    mcp.tool()(form_analyzer)
    mcp.tool()(cookie_tester)
    mcp.tool()(js_analyzer)

    # HTTP request and reconnaissance tools (replacing Chrome browser)
    mcp.tool()(curl_request)
    mcp.tool()(dnsrecon_scan)
    mcp.tool()(httpx_probe)
    mcp.tool()(arjun_discover)

    return mcp

# =============================================================================
# Constants
# =============================================================================
DEFAULT_TIMEOUT = 30
MAX_TIMEOUT = 300
OUTPUT_DIR = Path("/app/outputs")

# Common user agent
DEFAULT_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

# Regex patterns for secret detection
SECRET_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "AWS Secret Key": r"[0-9a-zA-Z/+]{40}",
    "API Key": r"['\"]?api[_-]?key['\"]?\s*[:=]\s*['\"]?([a-zA-Z0-9_-]{20,})['\"]?",
    "Bearer Token": r"['\"]?bearer['\"]?\s*[:=]\s*['\"]?([a-zA-Z0-9_.-]+)['\"]?",
    "JWT Token": r"eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*",
    "Private Key": r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----",
    "GitHub Token": r"gh[pousr]_[A-Za-z0-9_]{36,}",
    "Google API Key": r"AIza[0-9A-Za-z_-]{35}",
    "Slack Token": r"xox[baprs]-[0-9a-zA-Z]{10,}",
    "Password Field": r"['\"]?password['\"]?\s*[:=]\s*['\"]?([^'\"]+)['\"]?",
    "Secret Field": r"['\"]?secret['\"]?\s*[:=]\s*['\"]?([^'\"]+)['\"]?",
}

# Regex patterns for endpoint detection in JS
ENDPOINT_PATTERNS = [
    r'["\']/(api|v[0-9]+|graphql|rest|auth|login|admin|user|data)[^"\']*["\']',
    r'fetch\s*\(\s*["\']([^"\']+)["\']',
    r'axios\.[a-z]+\s*\(\s*["\']([^"\']+)["\']',
    r'\$\.(get|post|ajax)\s*\(\s*["\']([^"\']+)["\']',
    r'http[s]?://[^\s"\'<>]+',
    r'["\']/(api|v[0-9])/[a-zA-Z0-9/_-]+["\']',
    r'endpoint["\']?\s*[:=]\s*["\']([^"\']+)["\']',
    r'url["\']?\s*[:=]\s*["\']([^"\']+)["\']',
]


def save_output(tool_name: str, target: str, content: str) -> str:
    """Save tool output to file and return the path."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = re.sub(r"[^\w\-.]", "_", target)[:50]
    filename = f"{tool_name}_{safe_target}_{timestamp}.txt"
    filepath = OUTPUT_DIR / filename

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    filepath.write_text(content)

    return str(filepath)


def parse_headers(headers_str: Optional[str]) -> dict:
    """Parse header string 'Header1:Value1,Header2:Value2' into dict."""
    if not headers_str:
        return {"User-Agent": DEFAULT_USER_AGENT}

    headers = {"User-Agent": DEFAULT_USER_AGENT}
    for header in headers_str.split(","):
        if ":" in header:
            key, value = header.split(":", 1)
            headers[key.strip()] = value.strip()
    return headers


# =============================================================================
# Tool 1: web_fetch - Fetch and Parse Web Content
# =============================================================================

async def web_fetch(
    url: str,
    follow_redirects: bool = True,
    extract_links: bool = False,
    extract_forms: bool = False,
    extract_scripts: bool = False,
    extract_comments: bool = False,
    headers: Optional[str] = None,
    timeout: int = 30,
) -> str:
    """
    Fetch web page content and optionally extract structured data.

    Args:
        url: Target URL to fetch
        follow_redirects: Follow HTTP redirects (default True)
        extract_links: Extract all links from the page
        extract_forms: Extract form elements and their fields
        extract_scripts: Extract script sources and inline scripts
        extract_comments: Extract HTML comments
        headers: Custom headers (format: 'Header1:Value1,Header2:Value2')
        timeout: Request timeout in seconds (default 30)

    Returns:
        Page content with extracted data based on options
    """
    # Validate URL
    target_info = validate_target(url, allowed_types=[TargetType.URL])
    if not target_info["valid"]:
        return f"❌ Invalid URL: {target_info['error']}"

    request_headers = parse_headers(headers)
    timeout = min(timeout, MAX_TIMEOUT)

    try:
        async with httpx.AsyncClient(
            follow_redirects=follow_redirects,
            timeout=timeout,
            verify=False  # Allow self-signed certs for pentesting
        ) as client:
            response = await client.get(target_info["sanitized"], headers=request_headers)

        # Parse HTML
        soup = BeautifulSoup(response.text, "lxml")

        # Build result
        result_parts = []

        # Basic info
        result_parts.append(f"**URL:** {response.url}")
        result_parts.append(f"**Status:** {response.status_code} {response.reason_phrase}")
        result_parts.append(f"**Content-Type:** {response.headers.get('content-type', 'unknown')}")
        result_parts.append(f"**Content-Length:** {len(response.text)} bytes")

        # Page title
        title = soup.find("title")
        if title:
            result_parts.append(f"**Title:** {title.get_text(strip=True)}")

        # Meta description
        meta_desc = soup.find("meta", attrs={"name": "description"})
        if meta_desc and meta_desc.get("content"):
            result_parts.append(f"**Description:** {meta_desc['content'][:200]}")

        result_parts.append("")

        # Extract links
        if extract_links:
            links = []
            for a in soup.find_all("a", href=True):
                href = a["href"]
                text = a.get_text(strip=True)[:50] or "[no text]"
                full_url = urljoin(str(response.url), href)
                links.append(f"  - {text}: {full_url}")

            result_parts.append(f"### Links Found ({len(links)})")
            result_parts.extend(links[:50])  # Limit to 50 links
            if len(links) > 50:
                result_parts.append(f"  ... and {len(links) - 50} more")
            result_parts.append("")

        # Extract forms
        if extract_forms:
            forms = soup.find_all("form")
            result_parts.append(f"### Forms Found ({len(forms)})")
            for i, form in enumerate(forms, 1):
                action = form.get("action", "[no action]")
                method = form.get("method", "GET").upper()
                result_parts.append(f"  **Form {i}:** {method} {action}")

                inputs = form.find_all(["input", "textarea", "select"])
                for inp in inputs:
                    inp_type = inp.get("type", inp.name)
                    inp_name = inp.get("name", "[no name]")
                    result_parts.append(f"    - {inp_name} ({inp_type})")
            result_parts.append("")

        # Extract scripts
        if extract_scripts:
            scripts = soup.find_all("script")
            external_scripts = []
            inline_count = 0

            for script in scripts:
                if script.get("src"):
                    src = urljoin(str(response.url), script["src"])
                    external_scripts.append(src)
                else:
                    inline_count += 1

            result_parts.append(f"### Scripts Found ({len(scripts)} total)")
            result_parts.append(f"  **Inline Scripts:** {inline_count}")
            result_parts.append(f"  **External Scripts:** {len(external_scripts)}")
            for src in external_scripts[:20]:
                result_parts.append(f"    - {src}")
            if len(external_scripts) > 20:
                result_parts.append(f"    ... and {len(external_scripts) - 20} more")
            result_parts.append("")

        # Extract comments
        if extract_comments:
            from bs4 import Comment
            comments = soup.find_all(string=lambda text: isinstance(text, Comment))
            result_parts.append(f"### HTML Comments Found ({len(comments)})")
            for comment in comments[:10]:
                clean_comment = str(comment).strip()[:100]
                if clean_comment:
                    result_parts.append(f"  - {clean_comment}")
            if len(comments) > 10:
                result_parts.append(f"  ... and {len(comments) - 10} more")
            result_parts.append("")

        # Page preview (first 500 chars of text)
        page_text = soup.get_text(separator=" ", strip=True)[:500]
        result_parts.append("### Page Text Preview")
        result_parts.append(page_text)

        formatted = "\n".join(result_parts)
        output_file = save_output("web_fetch", url, formatted)

        return f"""
## 🌐 Web Fetch Results

{formatted}

**Output saved:** {output_file}
"""

    except httpx.TimeoutException:
        return f"❌ Request timed out after {timeout} seconds"
    except httpx.RequestError as e:
        return f"❌ Request failed: {str(e)}"
    except Exception as e:
        return f"❌ Error: {str(e)}"


# =============================================================================
# Tool 2: endpoint_extractor - Find API Endpoints
# =============================================================================

async def endpoint_extractor(
    target: str,
    scan_js: bool = True,
    scan_sitemap: bool = True,
    scan_robots: bool = True,
    scan_html: bool = True,
    timeout: int = 120,
) -> str:
    """
    Extract API endpoints from various sources on a target website.

    Args:
        target: Target URL or domain
        scan_js: Scan JavaScript files for endpoints
        scan_sitemap: Check sitemap.xml for URLs
        scan_robots: Check robots.txt for paths
        scan_html: Scan HTML for API references
        timeout: Total timeout in seconds (default 120)

    Returns:
        List of discovered endpoints categorized by source
    """
    # Validate URL
    target_info = validate_target(target, allowed_types=[TargetType.URL, TargetType.HOSTNAME])
    if not target_info["valid"]:
        return f"❌ Invalid target: {target_info['error']}"

    # Ensure URL has protocol
    base_url = target_info["sanitized"]
    if not base_url.startswith("http"):
        base_url = f"https://{base_url}"

    parsed = urlparse(base_url)
    base_domain = f"{parsed.scheme}://{parsed.netloc}"

    endpoints = {
        "robots_txt": [],
        "sitemap": [],
        "javascript": [],
        "html": [],
    }

    request_headers = {"User-Agent": DEFAULT_USER_AGENT}

    async with httpx.AsyncClient(
        follow_redirects=True,
        timeout=timeout,
        verify=False
    ) as client:

        # Scan robots.txt
        if scan_robots:
            try:
                response = await client.get(f"{base_domain}/robots.txt", headers=request_headers)
                if response.status_code == 200:
                    for line in response.text.split("\n"):
                        if line.lower().startswith(("disallow:", "allow:")):
                            path = line.split(":", 1)[1].strip()
                            if path and path != "/":
                                endpoints["robots_txt"].append(path)
            except Exception:
                pass

        # Scan sitemap.xml
        if scan_sitemap:
            try:
                response = await client.get(f"{base_domain}/sitemap.xml", headers=request_headers)
                if response.status_code == 200:
                    # Extract URLs from sitemap
                    urls = re.findall(r"<loc>([^<]+)</loc>", response.text)
                    for url in urls[:100]:  # Limit to 100
                        path = urlparse(url).path
                        if path and path != "/":
                            endpoints["sitemap"].append(path)
            except Exception:
                pass

        # Scan main page HTML
        if scan_html or scan_js:
            try:
                response = await client.get(base_url, headers=request_headers)
                if response.status_code == 200:
                    soup = BeautifulSoup(response.text, "lxml")

                    # Extract endpoints from HTML
                    if scan_html:
                        # Find API references in data attributes
                        for tag in soup.find_all(attrs={"data-api": True}):
                            endpoints["html"].append(tag["data-api"])

                        for tag in soup.find_all(attrs={"data-url": True}):
                            endpoints["html"].append(tag["data-url"])

                        # Find endpoints in inline scripts
                        for script in soup.find_all("script"):
                            if script.string:
                                for pattern in ENDPOINT_PATTERNS:
                                    matches = re.findall(pattern, script.string, re.IGNORECASE)
                                    for match in matches:
                                        if isinstance(match, tuple):
                                            match = match[-1]  # Get last group
                                        if match and not match.startswith("//"):
                                            endpoints["html"].append(match)

                    # Scan external JS files
                    if scan_js:
                        js_urls = []
                        for script in soup.find_all("script", src=True):
                            js_url = urljoin(base_url, script["src"])
                            if parsed.netloc in js_url:  # Only same-domain JS
                                js_urls.append(js_url)

                        # Fetch and scan JS files (limit to 10)
                        for js_url in js_urls[:10]:
                            try:
                                js_response = await client.get(js_url, headers=request_headers)
                                if js_response.status_code == 200:
                                    for pattern in ENDPOINT_PATTERNS:
                                        matches = re.findall(pattern, js_response.text, re.IGNORECASE)
                                        for match in matches:
                                            if isinstance(match, tuple):
                                                match = match[-1]
                                            if match and not match.startswith("//"):
                                                endpoints["javascript"].append(match)
                            except Exception:
                                continue
            except Exception:
                pass

    # Deduplicate and format results
    for key in endpoints:
        endpoints[key] = sorted(set(endpoints[key]))

    total_count = sum(len(v) for v in endpoints.values())

    result_parts = [f"**Target:** {target}", f"**Total Endpoints Found:** {total_count}", ""]

    if endpoints["robots_txt"]:
        result_parts.append(f"### From robots.txt ({len(endpoints['robots_txt'])})")
        for path in endpoints["robots_txt"][:30]:
            result_parts.append(f"  - {path}")
        result_parts.append("")

    if endpoints["sitemap"]:
        result_parts.append(f"### From sitemap.xml ({len(endpoints['sitemap'])})")
        for path in endpoints["sitemap"][:30]:
            result_parts.append(f"  - {path}")
        result_parts.append("")

    if endpoints["javascript"]:
        result_parts.append(f"### From JavaScript ({len(endpoints['javascript'])})")
        for path in endpoints["javascript"][:50]:
            result_parts.append(f"  - {path}")
        result_parts.append("")

    if endpoints["html"]:
        result_parts.append(f"### From HTML ({len(endpoints['html'])})")
        for path in endpoints["html"][:30]:
            result_parts.append(f"  - {path}")
        result_parts.append("")

    formatted = "\n".join(result_parts)
    output_file = save_output("endpoint_extractor", target, formatted)

    return f"""
## 🔍 Endpoint Extractor Results

{formatted}

**Output saved:** {output_file}
"""


# =============================================================================
# Tool 3: response_analyzer - Analyze HTTP Responses
# =============================================================================

async def response_analyzer(
    url: str,
    method: str = "GET",
    data: Optional[str] = None,
    headers: Optional[str] = None,
    extract_pattern: Optional[str] = None,
    json_path: Optional[str] = None,
    show_headers: bool = True,
    timeout: int = 30,
) -> str:
    """
    Make HTTP request and analyze the response in detail.

    Args:
        url: Target URL
        method: HTTP method (GET, POST, PUT, DELETE, etc.)
        data: Request body data (for POST/PUT)
        headers: Custom headers (format: 'Header1:Value1,Header2:Value2')
        extract_pattern: Regex pattern to extract from response
        json_path: JSONPath expression to extract from JSON response
        show_headers: Show response headers (default True)
        timeout: Request timeout in seconds (default 30)

    Returns:
        Detailed response analysis with extracted data
    """
    # Validate URL
    target_info = validate_target(url, allowed_types=[TargetType.URL])
    if not target_info["valid"]:
        return f"❌ Invalid URL: {target_info['error']}"

    request_headers = parse_headers(headers)
    timeout = min(timeout, MAX_TIMEOUT)
    method = method.upper()

    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=timeout,
            verify=False
        ) as client:

            # Prepare request data
            request_data = None
            json_data = None

            if data:
                # Try to parse as JSON
                try:
                    json_data = json.loads(data)
                except json.JSONDecodeError:
                    request_data = data

            # Make request
            response = await client.request(
                method,
                target_info["sanitized"],
                headers=request_headers,
                data=request_data,
                json=json_data,
            )

        result_parts = []

        # Request info
        result_parts.append("### Request")
        result_parts.append(f"**Method:** {method}")
        result_parts.append(f"**URL:** {response.url}")
        if data:
            result_parts.append(f"**Body:** {data[:200]}{'...' if len(data) > 200 else ''}")
        result_parts.append("")

        # Response info
        result_parts.append("### Response")
        result_parts.append(f"**Status:** {response.status_code} {response.reason_phrase}")
        result_parts.append(f"**Content-Type:** {response.headers.get('content-type', 'unknown')}")
        result_parts.append(f"**Content-Length:** {len(response.text)} bytes")
        result_parts.append("")

        # Response headers
        if show_headers:
            result_parts.append("### Response Headers")
            for key, value in response.headers.items():
                result_parts.append(f"  **{key}:** {value}")
            result_parts.append("")

        # Extract with regex pattern
        if extract_pattern:
            result_parts.append("### Pattern Extraction")
            try:
                matches = re.findall(extract_pattern, response.text, re.IGNORECASE)
                result_parts.append(f"**Pattern:** `{extract_pattern}`")
                result_parts.append(f"**Matches:** {len(matches)}")
                for match in matches[:20]:
                    if isinstance(match, tuple):
                        match = " | ".join(match)
                    result_parts.append(f"  - {match}")
                if len(matches) > 20:
                    result_parts.append(f"  ... and {len(matches) - 20} more")
            except re.error as e:
                result_parts.append(f"**Error:** Invalid regex pattern - {e}")
            result_parts.append("")

        # Extract with JSONPath
        if json_path:
            result_parts.append("### JSONPath Extraction")
            try:
                from jsonpath_ng import parse as jsonpath_parse
                json_response = response.json()
                jsonpath_expr = jsonpath_parse(json_path)
                matches = [match.value for match in jsonpath_expr.find(json_response)]
                result_parts.append(f"**JSONPath:** `{json_path}`")
                result_parts.append(f"**Matches:** {len(matches)}")
                for match in matches[:20]:
                    result_parts.append(f"  - {json.dumps(match) if isinstance(match, (dict, list)) else match}")
            except json.JSONDecodeError:
                result_parts.append("**Error:** Response is not valid JSON")
            except Exception as e:
                result_parts.append(f"**Error:** {str(e)}")
            result_parts.append("")

        # Response body preview
        result_parts.append("### Response Body Preview")
        content_type = response.headers.get("content-type", "")

        if "json" in content_type:
            try:
                json_response = response.json()
                pretty_json = json.dumps(json_response, indent=2)[:1000]
                result_parts.append(f"```json\n{pretty_json}\n```")
            except json.JSONDecodeError:
                result_parts.append(response.text[:1000])
        else:
            result_parts.append(response.text[:1000])

        if len(response.text) > 1000:
            result_parts.append(f"\n... ({len(response.text) - 1000} more bytes)")

        formatted = "\n".join(result_parts)
        output_file = save_output("response_analyzer", url, formatted)

        return f"""
## 📊 Response Analyzer Results

{formatted}

**Output saved:** {output_file}
"""

    except httpx.TimeoutException:
        return f"❌ Request timed out after {timeout} seconds"
    except httpx.RequestError as e:
        return f"❌ Request failed: {str(e)}"
    except Exception as e:
        return f"❌ Error: {str(e)}"


# =============================================================================
# Tool 4: form_analyzer - Analyze Web Forms
# =============================================================================

async def form_analyzer(
    url: str,
    analyze_csrf: bool = True,
    analyze_validation: bool = True,
    headers: Optional[str] = None,
    timeout: int = 60,
) -> str:
    """
    Analyze web forms for security testing purposes.

    Args:
        url: Target URL containing forms
        analyze_csrf: Check for CSRF protection tokens
        analyze_validation: Analyze client-side validation
        headers: Custom headers (format: 'Header1:Value1,Header2:Value2')
        timeout: Request timeout in seconds (default 60)

    Returns:
        Detailed analysis of forms including fields, methods, and security features
    """
    # Validate URL
    target_info = validate_target(url, allowed_types=[TargetType.URL])
    if not target_info["valid"]:
        return f"❌ Invalid URL: {target_info['error']}"

    request_headers = parse_headers(headers)
    timeout = min(timeout, MAX_TIMEOUT)

    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=timeout,
            verify=False
        ) as client:
            response = await client.get(target_info["sanitized"], headers=request_headers)

        soup = BeautifulSoup(response.text, "lxml")
        forms = soup.find_all("form")

        if not forms:
            return f"❌ No forms found on {url}"

        result_parts = [f"**URL:** {url}", f"**Forms Found:** {len(forms)}", ""]

        for i, form in enumerate(forms, 1):
            result_parts.append(f"## Form {i}")
            result_parts.append("")

            # Basic form info
            action = form.get("action", "[current page]")
            method = form.get("method", "GET").upper()
            enctype = form.get("enctype", "application/x-www-form-urlencoded")
            form_id = form.get("id", "[no id]")
            form_class = form.get("class", [])

            if action and not action.startswith(("http", "/")):
                action = urljoin(str(response.url), action)

            result_parts.append(f"**Action:** {action}")
            result_parts.append(f"**Method:** {method}")
            result_parts.append(f"**Enctype:** {enctype}")
            result_parts.append(f"**ID:** {form_id}")
            result_parts.append(f"**Classes:** {' '.join(form_class) if form_class else '[none]'}")
            result_parts.append("")

            # Form fields
            result_parts.append("### Fields")
            inputs = form.find_all(["input", "textarea", "select", "button"])

            hidden_fields = []
            visible_fields = []

            for inp in inputs:
                field_info = {
                    "tag": inp.name,
                    "type": inp.get("type", inp.name),
                    "name": inp.get("name", "[no name]"),
                    "id": inp.get("id", ""),
                    "value": inp.get("value", ""),
                    "required": inp.has_attr("required"),
                    "pattern": inp.get("pattern", ""),
                    "maxlength": inp.get("maxlength", ""),
                    "minlength": inp.get("minlength", ""),
                    "placeholder": inp.get("placeholder", ""),
                }

                if inp.get("type") == "hidden":
                    hidden_fields.append(field_info)
                else:
                    visible_fields.append(field_info)

            # Visible fields
            if visible_fields:
                result_parts.append("**Visible Fields:**")
                for field in visible_fields:
                    validation_notes = []
                    if field["required"]:
                        validation_notes.append("required")
                    if field["pattern"]:
                        validation_notes.append(f"pattern={field['pattern']}")
                    if field["maxlength"]:
                        validation_notes.append(f"maxlength={field['maxlength']}")

                    validation_str = f" [{', '.join(validation_notes)}]" if validation_notes else ""
                    result_parts.append(f"  - **{field['name']}** ({field['type']}){validation_str}")

            # Hidden fields
            if hidden_fields:
                result_parts.append("")
                result_parts.append("**Hidden Fields:**")
                for field in hidden_fields:
                    value_preview = field["value"][:50] + "..." if len(field["value"]) > 50 else field["value"]
                    result_parts.append(f"  - **{field['name']}**: {value_preview or '[empty]'}")

            # CSRF analysis
            if analyze_csrf:
                result_parts.append("")
                result_parts.append("### CSRF Analysis")

                csrf_indicators = ["csrf", "token", "_token", "authenticity", "xsrf", "nonce"]
                csrf_found = False

                for field in hidden_fields:
                    field_name_lower = field["name"].lower()
                    if any(indicator in field_name_lower for indicator in csrf_indicators):
                        csrf_found = True
                        result_parts.append(f"  ✅ CSRF token found: **{field['name']}**")
                        result_parts.append(f"     Token preview: {field['value'][:30]}...")

                if not csrf_found:
                    result_parts.append("  ⚠️ No CSRF token detected - form may be vulnerable")

            # Client-side validation analysis
            if analyze_validation:
                result_parts.append("")
                result_parts.append("### Validation Analysis")

                validation_issues = []
                for field in visible_fields:
                    if field["type"] in ["email", "password", "text", "number"]:
                        if not field["required"] and field["type"] in ["email", "password"]:
                            validation_issues.append(f"⚠️ {field['name']}: Not marked as required")
                        if field["type"] == "password" and not field["pattern"]:
                            validation_issues.append(f"⚠️ {field['name']}: No password pattern validation")
                        if field["type"] == "email" and not field["pattern"]:
                            validation_issues.append(f"ℹ️ {field['name']}: Using browser email validation")

                if validation_issues:
                    for issue in validation_issues:
                        result_parts.append(f"  {issue}")
                else:
                    result_parts.append("  ✅ No obvious validation issues found")

            result_parts.append("")
            result_parts.append("---")
            result_parts.append("")

        formatted = "\n".join(result_parts)
        output_file = save_output("form_analyzer", url, formatted)

        return f"""
## 📝 Form Analyzer Results

{formatted}

**Output saved:** {output_file}
"""

    except httpx.TimeoutException:
        return f"❌ Request timed out after {timeout} seconds"
    except httpx.RequestError as e:
        return f"❌ Request failed: {str(e)}"
    except Exception as e:
        return f"❌ Error: {str(e)}"


# =============================================================================
# Tool 5: cookie_tester - Test Cookie Security
# =============================================================================

async def cookie_tester(
    url: str,
    check_security_flags: bool = True,
    check_scope: bool = True,
    headers: Optional[str] = None,
    timeout: int = 30,
) -> str:
    """
    Analyze cookies set by a website for security issues.

    Args:
        url: Target URL
        check_security_flags: Check HttpOnly, Secure, SameSite flags
        check_scope: Analyze cookie domain and path scope
        headers: Custom headers (format: 'Header1:Value1,Header2:Value2')
        timeout: Request timeout in seconds (default 30)

    Returns:
        Security analysis of all cookies set by the target
    """
    # Validate URL
    target_info = validate_target(url, allowed_types=[TargetType.URL])
    if not target_info["valid"]:
        return f"❌ Invalid URL: {target_info['error']}"

    request_headers = parse_headers(headers)
    timeout = min(timeout, MAX_TIMEOUT)

    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=timeout,
            verify=False
        ) as client:
            response = await client.get(target_info["sanitized"], headers=request_headers)

        # Get Set-Cookie headers
        set_cookie_headers = response.headers.get_list("set-cookie")

        if not set_cookie_headers:
            return f"""
## 🍪 Cookie Tester Results

**URL:** {url}
**Status:** {response.status_code}

⚠️ No cookies were set by this response.

This could mean:
- The page doesn't set cookies
- Cookies are set via JavaScript (not visible in HTTP headers)
- Cookies require authentication/session to be set
"""

        result_parts = [
            f"**URL:** {url}",
            f"**Status:** {response.status_code}",
            f"**Cookies Found:** {len(set_cookie_headers)}",
            ""
        ]

        security_issues = []

        for i, cookie_header in enumerate(set_cookie_headers, 1):
            result_parts.append(f"## Cookie {i}")
            result_parts.append("")

            # Parse cookie
            parts = cookie_header.split(";")
            cookie_value = parts[0]
            cookie_name = cookie_value.split("=")[0].strip()
            cookie_data = cookie_value.split("=", 1)[1] if "=" in cookie_value else ""

            result_parts.append(f"**Name:** {cookie_name}")
            result_parts.append(f"**Value:** {cookie_data[:50]}{'...' if len(cookie_data) > 50 else ''}")

            # Parse attributes
            attributes = {}
            for part in parts[1:]:
                part = part.strip()
                if "=" in part:
                    key, value = part.split("=", 1)
                    attributes[key.lower()] = value
                else:
                    attributes[part.lower()] = True

            if check_security_flags:
                result_parts.append("")
                result_parts.append("### Security Flags")

                # HttpOnly
                if "httponly" in attributes:
                    result_parts.append("  ✅ HttpOnly: Yes (protected from JavaScript)")
                else:
                    result_parts.append("  ⚠️ HttpOnly: No (accessible via JavaScript)")
                    security_issues.append(f"{cookie_name}: Missing HttpOnly flag")

                # Secure
                if "secure" in attributes:
                    result_parts.append("  ✅ Secure: Yes (HTTPS only)")
                else:
                    result_parts.append("  ⚠️ Secure: No (sent over HTTP)")
                    if "session" in cookie_name.lower() or "auth" in cookie_name.lower():
                        security_issues.append(f"{cookie_name}: Missing Secure flag on sensitive cookie")

                # SameSite
                samesite = attributes.get("samesite", "").lower()
                if samesite == "strict":
                    result_parts.append("  ✅ SameSite: Strict (best CSRF protection)")
                elif samesite == "lax":
                    result_parts.append("  ⚠️ SameSite: Lax (partial CSRF protection)")
                elif samesite == "none":
                    result_parts.append("  ❌ SameSite: None (no CSRF protection)")
                    security_issues.append(f"{cookie_name}: SameSite=None allows cross-site requests")
                else:
                    result_parts.append("  ⚠️ SameSite: Not set (browser default applies)")

            if check_scope:
                result_parts.append("")
                result_parts.append("### Scope")

                domain = attributes.get("domain", "[origin only]")
                path = attributes.get("path", "/")
                expires = attributes.get("expires", "")
                max_age = attributes.get("max-age", "")

                result_parts.append(f"  **Domain:** {domain}")
                result_parts.append(f"  **Path:** {path}")

                if expires:
                    result_parts.append(f"  **Expires:** {expires}")
                elif max_age:
                    result_parts.append(f"  **Max-Age:** {max_age} seconds")
                else:
                    result_parts.append("  **Expires:** Session (deleted on browser close)")

            result_parts.append("")
            result_parts.append("---")
            result_parts.append("")

        # Summary
        result_parts.append("## Security Summary")
        result_parts.append("")

        if security_issues:
            result_parts.append("### ⚠️ Issues Found")
            for issue in security_issues:
                result_parts.append(f"  - {issue}")
        else:
            result_parts.append("✅ No major security issues found with cookie configuration")

        formatted = "\n".join(result_parts)
        output_file = save_output("cookie_tester", url, formatted)

        return f"""
## 🍪 Cookie Tester Results

{formatted}

**Output saved:** {output_file}
"""

    except httpx.TimeoutException:
        return f"❌ Request timed out after {timeout} seconds"
    except httpx.RequestError as e:
        return f"❌ Request failed: {str(e)}"
    except Exception as e:
        return f"❌ Error: {str(e)}"


# =============================================================================
# Tool 6: js_analyzer - Analyze JavaScript Files
# =============================================================================

async def js_analyzer(
    target: str,
    find_endpoints: bool = True,
    find_secrets: bool = True,
    find_comments: bool = True,
    max_files: int = 20,
    timeout: int = 120,
) -> str:
    """
    Analyze JavaScript files for endpoints, secrets, and sensitive data.

    Args:
        target: Target URL (will find and analyze JS files on the page)
        find_endpoints: Extract API endpoints and URLs
        find_secrets: Search for API keys, tokens, passwords
        find_comments: Extract code comments (may contain TODOs, credentials)
        max_files: Maximum JS files to analyze (default 20)
        timeout: Total timeout in seconds (default 120)

    Returns:
        Analysis results including endpoints, secrets, and interesting comments
    """
    # Validate URL
    target_info = validate_target(target, allowed_types=[TargetType.URL])
    if not target_info["valid"]:
        return f"❌ Invalid target: {target_info['error']}"

    base_url = target_info["sanitized"]
    parsed = urlparse(base_url)

    results = {
        "endpoints": [],
        "secrets": [],
        "comments": [],
        "files_analyzed": [],
    }

    request_headers = {"User-Agent": DEFAULT_USER_AGENT}

    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=timeout,
            verify=False
        ) as client:

            # First, get the main page to find JS files
            response = await client.get(base_url, headers=request_headers)
            soup = BeautifulSoup(response.text, "lxml")

            # Collect JS URLs
            js_urls = []

            # External scripts
            for script in soup.find_all("script", src=True):
                js_url = urljoin(base_url, script["src"])
                js_urls.append(js_url)

            # Also analyze inline scripts
            inline_scripts = []
            for script in soup.find_all("script"):
                if script.string and len(script.string.strip()) > 50:
                    inline_scripts.append(script.string)

            # Limit files
            js_urls = js_urls[:max_files]

            # Analyze external JS files
            for js_url in js_urls:
                try:
                    js_response = await client.get(js_url, headers=request_headers)
                    if js_response.status_code == 200:
                        results["files_analyzed"].append(js_url)
                        js_content = js_response.text

                        # Find endpoints
                        if find_endpoints:
                            for pattern in ENDPOINT_PATTERNS:
                                matches = re.findall(pattern, js_content, re.IGNORECASE)
                                for match in matches:
                                    if isinstance(match, tuple):
                                        match = match[-1]
                                    if match and len(match) > 3:
                                        results["endpoints"].append({
                                            "endpoint": match,
                                            "source": js_url.split("/")[-1],
                                        })

                        # Find secrets
                        if find_secrets:
                            for secret_type, pattern in SECRET_PATTERNS.items():
                                matches = re.findall(pattern, js_content, re.IGNORECASE)
                                for match in matches:
                                    if isinstance(match, tuple):
                                        match = match[0]
                                    if match and len(match) > 5:
                                        results["secrets"].append({
                                            "type": secret_type,
                                            "value": match[:50] + "..." if len(match) > 50 else match,
                                            "source": js_url.split("/")[-1],
                                        })

                        # Find comments
                        if find_comments:
                            # Single-line comments
                            single_comments = re.findall(r"//\s*(.+)$", js_content, re.MULTILINE)
                            # Multi-line comments
                            multi_comments = re.findall(r"/\*\s*([\s\S]*?)\s*\*/", js_content)

                            interesting_keywords = ["todo", "fixme", "hack", "password", "secret", "key", "token", "api", "admin", "debug", "test"]

                            for comment in single_comments + multi_comments:
                                comment_lower = comment.lower()
                                if any(kw in comment_lower for kw in interesting_keywords):
                                    results["comments"].append({
                                        "comment": comment[:100] + "..." if len(comment) > 100 else comment,
                                        "source": js_url.split("/")[-1],
                                    })

                except Exception:
                    continue

            # Analyze inline scripts too
            for i, script_content in enumerate(inline_scripts[:5], 1):
                source_name = f"inline_script_{i}"

                if find_endpoints:
                    for pattern in ENDPOINT_PATTERNS:
                        matches = re.findall(pattern, script_content, re.IGNORECASE)
                        for match in matches:
                            if isinstance(match, tuple):
                                match = match[-1]
                            if match and len(match) > 3:
                                results["endpoints"].append({
                                    "endpoint": match,
                                    "source": source_name,
                                })

                if find_secrets:
                    for secret_type, pattern in SECRET_PATTERNS.items():
                        matches = re.findall(pattern, script_content, re.IGNORECASE)
                        for match in matches:
                            if isinstance(match, tuple):
                                match = match[0]
                            if match and len(match) > 5:
                                results["secrets"].append({
                                    "type": secret_type,
                                    "value": match[:50] + "..." if len(match) > 50 else match,
                                    "source": source_name,
                                })

        # Deduplicate results
        seen_endpoints = set()
        unique_endpoints = []
        for ep in results["endpoints"]:
            if ep["endpoint"] not in seen_endpoints:
                seen_endpoints.add(ep["endpoint"])
                unique_endpoints.append(ep)
        results["endpoints"] = unique_endpoints[:100]  # Limit output

        # Format output
        result_parts = [
            f"**Target:** {target}",
            f"**JS Files Analyzed:** {len(results['files_analyzed'])}",
            f"**Inline Scripts Analyzed:** {len(inline_scripts[:5])}",
            ""
        ]

        if results["secrets"]:
            result_parts.append(f"## 🔑 Secrets Found ({len(results['secrets'])})")
            result_parts.append("")
            result_parts.append("⚠️ **WARNING: These may be sensitive values!**")
            result_parts.append("")
            for secret in results["secrets"][:20]:
                result_parts.append(f"  - **{secret['type']}** in `{secret['source']}`")
                result_parts.append(f"    Value: `{secret['value']}`")
            if len(results["secrets"]) > 20:
                result_parts.append(f"  ... and {len(results['secrets']) - 20} more")
            result_parts.append("")

        if results["endpoints"]:
            result_parts.append(f"## 🔗 Endpoints Found ({len(results['endpoints'])})")
            result_parts.append("")
            for ep in results["endpoints"][:50]:
                result_parts.append(f"  - `{ep['endpoint']}` (from {ep['source']})")
            if len(results["endpoints"]) > 50:
                result_parts.append(f"  ... and {len(results['endpoints']) - 50} more")
            result_parts.append("")

        if results["comments"]:
            result_parts.append(f"## 💬 Interesting Comments ({len(results['comments'])})")
            result_parts.append("")
            for comment in results["comments"][:20]:
                result_parts.append(f"  - `{comment['source']}`: {comment['comment']}")
            if len(results["comments"]) > 20:
                result_parts.append(f"  ... and {len(results['comments']) - 20} more")
            result_parts.append("")

        if results["files_analyzed"]:
            result_parts.append("## 📁 Files Analyzed")
            result_parts.append("")
            for f in results["files_analyzed"]:
                result_parts.append(f"  - {f}")

        formatted = "\n".join(result_parts)
        output_file = save_output("js_analyzer", target, formatted)

        return f"""
## 🔍 JavaScript Analyzer Results

{formatted}

**Output saved:** {output_file}
"""

    except httpx.TimeoutException:
        return f"❌ Request timed out after {timeout} seconds"
    except httpx.RequestError as e:
        return f"❌ Request failed: {str(e)}"
    except Exception as e:
        return f"❌ Error: {str(e)}"


# =============================================================================
# CLI Helper Function
# =============================================================================

async def run_cli_command(
    cmd: list[str],
    timeout: int = 120,
) -> dict:
    """Execute a CLI command asynchronously with timeout."""
    start_time = datetime.now()

    try:
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            limit=10 * 1024 * 1024,
        )

        stdout, stderr = await asyncio.wait_for(
            process.communicate(),
            timeout=timeout,
        )

        duration = (datetime.now() - start_time).total_seconds()

        return {
            "success": process.returncode == 0,
            "stdout": stdout.decode("utf-8", errors="replace"),
            "stderr": stderr.decode("utf-8", errors="replace"),
            "duration_seconds": round(duration, 2),
            "command": " ".join(cmd),
        }

    except asyncio.TimeoutError:
        # Kill the process to prevent it from running indefinitely
        try:
            process.kill()
            await process.wait()
        except ProcessLookupError:
            pass  # Process already terminated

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
        return {
            "success": False,
            "error": str(e),
            "stdout": "",
            "stderr": "",
            "duration_seconds": round(duration, 2),
            "command": " ".join(cmd),
        }


# =============================================================================
# Tool 7: curl_request - Simple HTTP Request Tool
# =============================================================================

async def curl_request(
    url: str,
    method: str = "GET",
    headers: Optional[str] = None,
    data: Optional[str] = None,
    follow_redirects: bool = True,
    timeout: int = 30,
) -> str:
    """
    Make a simple HTTP request (like curl).

    Args:
        url: Target URL
        method: HTTP method (GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS)
        headers: Custom headers (format: 'Header1:Value1,Header2:Value2')
        data: Request body data (for POST/PUT/PATCH)
        follow_redirects: Follow HTTP redirects (default True)
        timeout: Request timeout in seconds (default 30)

    Returns:
        HTTP response with status, headers, and body
    """
    # Validate URL
    target_info = validate_target(url, allowed_types=[TargetType.URL])
    if not target_info["valid"]:
        return f"❌ Invalid URL: {target_info['error']}"

    request_headers = parse_headers(headers)
    timeout = min(timeout, MAX_TIMEOUT)
    method = method.upper()

    try:
        async with httpx.AsyncClient(
            follow_redirects=follow_redirects,
            timeout=timeout,
            verify=False
        ) as client:

            # Prepare request data
            request_data = None
            json_data = None

            if data:
                try:
                    json_data = json.loads(data)
                except json.JSONDecodeError:
                    request_data = data

            response = await client.request(
                method,
                target_info["sanitized"],
                headers=request_headers,
                data=request_data,
                json=json_data,
            )

        # Build result
        result_parts = [
            f"**URL:** {response.url}",
            f"**Method:** {method}",
            f"**Status:** {response.status_code} {response.reason_phrase}",
            "",
            "### Response Headers",
        ]

        for key, value in response.headers.items():
            result_parts.append(f"  **{key}:** {value}")

        result_parts.append("")
        result_parts.append("### Response Body")

        content_type = response.headers.get("content-type", "")
        if "json" in content_type:
            try:
                json_response = response.json()
                pretty_json = json.dumps(json_response, indent=2)[:2000]
                result_parts.append(f"```json\n{pretty_json}\n```")
            except json.JSONDecodeError:
                result_parts.append(response.text[:2000])
        else:
            result_parts.append(response.text[:2000])

        if len(response.text) > 2000:
            result_parts.append(f"\n... ({len(response.text) - 2000} more bytes)")

        formatted = "\n".join(result_parts)

        return f"""
## 🌐 HTTP Request Results

{formatted}
"""

    except httpx.TimeoutException:
        return f"❌ Request timed out after {timeout} seconds"
    except httpx.RequestError as e:
        return f"❌ Request failed: {str(e)}"
    except Exception as e:
        return f"❌ Error: {str(e)}"


# =============================================================================
# Tool 8: dnsrecon_scan - DNS Reconnaissance
# =============================================================================

async def dnsrecon_scan(
    domain: str,
    scan_type: str = "std",
    timeout: int = 120,
) -> str:
    """
    Perform DNS reconnaissance using dnsrecon.

    Args:
        domain: Target domain to scan
        scan_type: Scan type - 'std' (standard), 'brt' (brute force), 'srv' (SRV records),
                   'axfr' (zone transfer), 'bing' (Bing search), 'crt' (certificate transparency)
        timeout: Command timeout in seconds (default 120)

    Returns:
        DNS reconnaissance results including records and subdomains
    """
    # Validate domain
    target_info = validate_target(domain, allowed_types=[TargetType.HOSTNAME])
    if not target_info["valid"]:
        return f"❌ Invalid domain: {target_info['error']}"

    # Build command
    cmd = ["dnsrecon", "-d", target_info["sanitized"]]

    # Scan type
    valid_types = ["std", "brt", "srv", "axfr", "bing", "crt", "snoop", "tld", "zonewalk"]
    if scan_type in valid_types:
        cmd.extend(["-t", scan_type])

    result = await run_cli_command(cmd, timeout=timeout)

    if not result["success"] and result.get("error"):
        return f"❌ DNS reconnaissance failed: {result['error']}"

    output = result["stdout"] or result["stderr"]
    output_file = save_output("dnsrecon", domain, output)

    return f"""
## 🔍 DNS Reconnaissance Results

**Domain:** {domain}
**Scan Type:** {scan_type}
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

### Results
```
{output[:3000]}
```
{"... (truncated)" if len(output) > 3000 else ""}
"""


# =============================================================================
# Tool 9: httpx_probe - HTTP Probing
# =============================================================================

async def httpx_probe(
    targets: str,
    ports: str = "80,443,8080,8443",
    threads: int = 50,
    timeout: int = 120,
) -> str:
    """
    Probe HTTP services on multiple targets using httpx.

    Args:
        targets: Target URL, domain, or comma-separated list of targets
        ports: Ports to probe (comma-separated, default: 80,443,8080,8443)
        threads: Number of concurrent threads (default 50)
        timeout: Command timeout in seconds (default 120)

    Returns:
        Live HTTP services with status codes and technologies
    """
    # Build command
    cmd = ["httpx"]

    # Handle single or multiple targets
    target_list = [t.strip() for t in targets.split(",")]

    # Add targets via stdin flag
    cmd.extend(["-l", "-"])  # Read from stdin

    # Add ports
    safe_ports = sanitize_input(ports, allow_chars="0-9,")
    if safe_ports:
        cmd.extend(["-ports", safe_ports])

    # Add threads
    threads = max(1, min(100, threads))
    cmd.extend(["-threads", str(threads)])

    # Add useful flags
    cmd.extend([
        "-status-code",
        "-title",
        "-tech-detect",
        "-follow-redirects",
        "-silent",
    ])

    # Run command with targets via stdin
    try:
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        stdin_data = "\n".join(target_list).encode()
        stdout, stderr = await asyncio.wait_for(
            process.communicate(input=stdin_data),
            timeout=timeout,
        )

        output = stdout.decode("utf-8", errors="replace")
        errors = stderr.decode("utf-8", errors="replace")

        if not output and errors:
            output = errors

    except asyncio.TimeoutError:
        return f"❌ HTTP probing timed out after {timeout} seconds"
    except Exception as e:
        return f"❌ HTTP probing failed: {str(e)}"

    output_file = save_output("httpx_probe", targets.split(",")[0], output)

    return f"""
## 🔎 HTTP Probe Results

**Targets:** {targets}
**Ports:** {ports}
**Output saved:** {output_file}

### Live Hosts
```
{output[:3000]}
```
{"... (truncated)" if len(output) > 3000 else ""}
"""


# =============================================================================
# Tool 10: arjun_discover - Hidden Parameter Discovery
# =============================================================================

async def arjun_discover(
    target: str,
    method: str = "GET",
    headers: Optional[str] = None,
    timeout: int = 120,
) -> str:
    """
    Discover hidden HTTP parameters using Arjun.

    Args:
        target: Target URL to scan for hidden parameters
        method: HTTP method to use (GET, POST, JSON, XML)
        headers: Custom headers (format: 'Header1:Value1,Header2:Value2')
        timeout: Command timeout in seconds (default 120)

    Returns:
        Discovered hidden parameters
    """
    # Validate URL
    target_info = validate_target(target, allowed_types=[TargetType.URL])
    if not target_info["valid"]:
        return f"❌ Invalid URL: {target_info['error']}"

    # Build command
    cmd = ["arjun", "-u", target_info["sanitized"]]

    # Method
    method = method.upper()
    if method in ["GET", "POST", "JSON", "XML"]:
        cmd.extend(["-m", method])

    # Headers
    if headers:
        for header in headers.split(","):
            if ":" in header:
                cmd.extend(["--headers", header.strip()])

    # Output format
    cmd.extend(["--stable"])

    result = await run_cli_command(cmd, timeout=timeout)

    if not result["success"] and result.get("error"):
        return f"❌ Parameter discovery failed: {result['error']}"

    output = result["stdout"] or result["stderr"]
    output_file = save_output("arjun", target, output)

    return f"""
## 🔑 Hidden Parameter Discovery Results

**Target:** {target}
**Method:** {method}
**Duration:** {result['duration_seconds']}s
**Output saved:** {output_file}

### Discovered Parameters
```
{output[:3000]}
```
{"... (truncated)" if len(output) > 3000 else ""}
"""
