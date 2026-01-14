# =============================================================================
# Kali Linux MCP Server - Web Penetration Testing Tools
# =============================================================================
# Purpose: MCP server with security tools for authorized penetration testing
# Author: Red Team Operations
# =============================================================================

FROM kalilinux/kali-rolling:latest

LABEL maintainer="Red Team Operations"
LABEL description="Kali MCP Server for Web Penetration Testing"
LABEL version="1.0"

# Avoid interactive prompts during installation
ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# =============================================================================
# APT Configuration for Reliability
# =============================================================================
# Replace problematic mirrors with reliable alternatives
RUN echo "deb http://kali.download/kali kali-rolling main contrib non-free non-free-firmware" > /etc/apt/sources.list && \
    echo "# Fallback mirrors" >> /etc/apt/sources.list && \
    echo "deb http://ftp.halifax.rwth-aachen.de/kali kali-rolling main contrib non-free non-free-firmware" >> /etc/apt/sources.list

# Configure apt for better reliability
RUN echo 'Acquire::Retries "5";' > /etc/apt/apt.conf.d/80-retries && \
    echo 'Acquire::http::Timeout "60";' >> /etc/apt/apt.conf.d/80-retries && \
    echo 'Acquire::https::Timeout "60";' >> /etc/apt/apt.conf.d/80-retries && \
    echo 'APT::Get::Assume-Yes "true";' >> /etc/apt/apt.conf.d/80-retries

# =============================================================================
# System Updates and Core Dependencies
# =============================================================================
RUN rm -rf /var/lib/apt/lists/* && \
    apt-get clean && \
    apt-get update && \
    apt-get upgrade -y || true && \
    apt-get install -y --no-install-recommends \
    curl \
    wget \
    git \
    vim-tiny \
    jq \
    tree \
    procps \
    net-tools \
    iputils-ping \
    dnsutils \
    python3 \
    python3-pip \
    python3-venv \
    python3-dev \
    build-essential \
    libffi-dev \
    libssl-dev \
    libcap2-bin \
    ca-certificates \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*

# =============================================================================
# Security Tools Installation (split for reliability)
# =============================================================================
# Core scanning tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    masscan \
    nikto \
    dirb \
    gobuster \
    ffuf \
    sqlmap \
    wpscan \
    exploitdb \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# SSL/TLS and web tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    sslscan \
    sslyze \
    testssl.sh \
    whatweb \
    wafw00f \
    httpie \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# DNS and subdomain tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    dnsenum \
    dnsrecon \
    fierce \
    sublist3r \
    amass \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Additional pentest tools (optional - continue even if some fail)
RUN apt-get update && apt-get install -y --no-install-recommends \
    arjun \
    nuclei \
    hydra \
    medusa \
    proxychains4 \
    && apt-get clean && rm -rf /var/lib/apt/lists/* || true

# CMS Scanners (optional)
RUN apt-get update && apt-get install -y --no-install-recommends \
    droopescan \
    joomscan \
    && apt-get clean && rm -rf /var/lib/apt/lists/* || true

# Update tool databases (ignore failures during build)
RUN searchsploit -u 2>/dev/null || echo "SearchSploit update skipped - run manually later"
RUN wpscan --update 2>/dev/null || echo "WPScan update skipped - run manually later"

# =============================================================================
# Create Non-Root User with Network Capabilities
# =============================================================================
ARG USERNAME=pentester
ARG USER_UID=1000
ARG USER_GID=1000

RUN groupadd --gid ${USER_GID} ${USERNAME} \
    && useradd --uid ${USER_UID} --gid ${USER_GID} -m ${USERNAME} \
    && mkdir -p /home/${USERNAME}/.local/bin \
    && chown -R ${USERNAME}:${USERNAME} /home/${USERNAME}

# =============================================================================
# Set Network Capabilities for Tools (allow non-root to use raw sockets)
# =============================================================================
RUN setcap cap_net_raw,cap_net_bind_service+eip /usr/bin/nmap || true \
    && setcap cap_net_raw,cap_net_bind_service+eip /usr/bin/masscan || true \
    && setcap cap_net_raw+eip /usr/bin/ping || true

# =============================================================================
# Python Virtual Environment & MCP Dependencies
# =============================================================================
WORKDIR /app

# Create virtual environment
RUN python3 -m venv /app/venv
ENV PATH="/app/venv/bin:$PATH"
ENV VIRTUAL_ENV="/app/venv"

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

# =============================================================================
# Application Files
# =============================================================================
COPY --chown=${USERNAME}:${USERNAME} src/ /app/src/
COPY --chown=${USERNAME}:${USERNAME} config/ /app/config/
COPY --chown=${USERNAME}:${USERNAME} scripts/ /app/scripts/

# Create directories for outputs and logs
RUN mkdir -p /app/outputs /app/logs /app/wordlists \
    && chown -R ${USERNAME}:${USERNAME} /app

# Copy common wordlists to a convenient location
RUN cp -r /usr/share/wordlists /app/wordlists/system 2>/dev/null || true \
    && cp -r /usr/share/dirb/wordlists /app/wordlists/dirb 2>/dev/null || true \
    && chown -R ${USERNAME}:${USERNAME} /app/wordlists

# =============================================================================
# Runtime Configuration
# =============================================================================
USER ${USERNAME}
WORKDIR /app

# Health check - verify Python MCP process is running (stdio mode doesn't use TCP)
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD pgrep -f "python3 -m src.main" > /dev/null || exit 1

# Default command (stdio mode for MCP)
CMD ["python3", "-m", "src.main"]
