#!/bin/bash
# =============================================================================
# Kali MCP Server - Build and Run Script
# =============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

log_info() { echo -e "${BLUE}[INFO]${NC} $1"; }
log_success() { echo -e "${GREEN}[SUCCESS]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }

# =============================================================================
# Commands
# =============================================================================

cmd_build() {
    log_info "Building Kali MCP Server Docker image..."
    cd "$PROJECT_DIR"
    docker build -t kali-mcp-server:latest .
    log_success "Build complete!"
}

cmd_run() {
    log_info "Starting Kali MCP Server..."
    cd "$PROJECT_DIR"
    docker-compose up -d
    log_success "Server started on http://localhost:8010"
    log_info "View logs: docker-compose logs -f"
}

cmd_stop() {
    log_info "Stopping Kali MCP Server..."
    cd "$PROJECT_DIR"
    docker-compose down
    log_success "Server stopped."
}

cmd_restart() {
    cmd_stop
    cmd_run
}

cmd_logs() {
    cd "$PROJECT_DIR"
    docker-compose logs -f
}

cmd_shell() {
    log_info "Opening shell in container..."
    docker-compose exec kali-mcp /bin/bash
}

cmd_test() {
    log_info "Running health check..."
    curl -s http://localhost:8000/health && echo
    
    log_info "Testing nmap availability..."
    docker-compose exec kali-mcp nmap --version | head -2
    
    log_info "Testing nikto availability..."
    docker-compose exec kali-mcp nikto -Version 2>/dev/null | head -2
    
    log_success "All tools available!"
}

cmd_clean() {
    log_warn "This will remove all containers, volumes, and images."
    read -p "Are you sure? (y/N): " confirm
    if [[ "$confirm" =~ ^[Yy]$ ]]; then
        cd "$PROJECT_DIR"
        docker-compose down -v --rmi all
        log_success "Cleanup complete."
    else
        log_info "Cancelled."
    fi
}

cmd_update_db() {
    log_info "Updating tool databases..."
    
    log_info "Updating SearchSploit..."
    docker-compose exec kali-mcp searchsploit -u
    
    log_info "Updating WPScan..."
    docker-compose exec kali-mcp wpscan --update
    
    log_info "Updating Nuclei templates..."
    docker-compose exec kali-mcp nuclei -ut
    
    log_success "Databases updated!"
}

cmd_help() {
    echo "Kali MCP Server Management Script"
    echo ""
    echo "Usage: $0 <command>"
    echo ""
    echo "Commands:"
    echo "  build      Build the Docker image"
    echo "  run        Start the server (docker-compose up)"
    echo "  stop       Stop the server (docker-compose down)"
    echo "  restart    Restart the server"
    echo "  logs       Follow container logs"
    echo "  shell      Open bash shell in container"
    echo "  test       Run health checks and verify tools"
    echo "  update-db  Update tool databases (searchsploit, wpscan, nuclei)"
    echo "  clean      Remove all containers, volumes, and images"
    echo "  help       Show this help message"
    echo ""
}

# =============================================================================
# Main
# =============================================================================

case "${1:-help}" in
    build)     cmd_build ;;
    run)       cmd_run ;;
    stop)      cmd_stop ;;
    restart)   cmd_restart ;;
    logs)      cmd_logs ;;
    shell)     cmd_shell ;;
    test)      cmd_test ;;
    update-db) cmd_update_db ;;
    clean)     cmd_clean ;;
    help|*)    cmd_help ;;
esac
