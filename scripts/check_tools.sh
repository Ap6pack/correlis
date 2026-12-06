#!/bin/sh
# Check the tools Correlis needs on this computer and explain how to fix what is missing.
#
#   scripts/check_tools.sh docker   # Docker, Docker Compose, and permission to use them
#   scripts/check_tools.sh node     # Node.js 20+ and npm, to build the web app
#   scripts/check_tools.sh all      # everything (used by `make doctor`)
#
# On success it prints the Compose command to use on its last line ("docker compose" or
# "docker-compose") when asked about docker, so the Makefile can use it.
set -u

want="${1:-all}"
problems=0
compose=""

say() { printf '%s\n' "$*" >&2; }
problem() { problems=$((problems + 1)); say ""; say "  ✗ $1"; shift; for line in "$@"; do say "    $line"; done; }

if [ "$(id -u)" = "0" ] && [ -n "${SUDO_USER:-}" ] && [ -z "${CORRELIS_SUDO_WARNED:-}" ]; then
    say ""
    say "  ! You are running this with sudo. That works, but files it creates (.venv, .env,"
    say "    .data, web/node_modules) become owned by root, and later commands without sudo"
    say "    fail with 'Permission denied'. Prefer letting your user run Docker:"
    say "      sudo usermod -aG docker $SUDO_USER     (then log out and back in)"
    say "    and run make without sudo. To give the files back to your user afterwards:"
    say "      sudo chown -R $SUDO_USER: .venv .env .data web/node_modules web/dist"
fi

check_docker() {
    if ! command -v docker >/dev/null 2>&1; then
        problem "Docker is not installed. Correlis runs its database in Docker." \
            "Install Docker Engine: https://docs.docker.com/engine/install/" \
            "(on macOS or Windows, install Docker Desktop)."
        return
    fi
    info="$(docker info 2>&1)"
    status=$?
    if [ "$status" -ne 0 ]; then
        case "$info" in
            *"permission denied"*|*"Permission denied"*)
                problem "Your user is not allowed to use Docker." \
                    "Add yourself to the docker group, then log out and back in:" \
                    "  sudo usermod -aG docker \$USER" \
                    "Check with: docker info";;
            *)
                problem "Docker is installed but not running." \
                    "Start it: sudo systemctl start docker   (or open Docker Desktop)," \
                    "wait until it is ready, then try again. Check with: docker info";;
        esac
        return
    fi
    if docker compose version >/dev/null 2>&1; then
        compose="docker compose"
    elif command -v docker-compose >/dev/null 2>&1 && docker-compose version >/dev/null 2>&1; then
        compose="docker-compose"
    fi
    install_help="The simplest fix works on any Linux system and needs no sudo: install Docker's
    official Compose plugin for your user only:
      mkdir -p ~/.docker/cli-plugins
      curl -fSL https://github.com/docker/compose/releases/latest/download/docker-compose-linux-\$(uname -m) \\
        -o ~/.docker/cli-plugins/docker-compose
      chmod +x ~/.docker/cli-plugins/docker-compose
    Or use your package manager: docker-compose-v2 (Ubuntu), docker-compose-plugin
    (Docker's own apt or dnf repository), docker-compose (Fedora, Arch).
    Check with: docker compose version"
    if [ -z "$compose" ]; then
        problem "Docker Compose is not installed. Correlis uses it to start PostgreSQL." \
            "(The error 'unknown shorthand flag: 'd' in -d' means the same thing.)" \
            "$install_help"
        return
    fi
    # compose.yaml uses env_file entries with path/required, added in Compose 2.24.
    version="$($compose version --short 2>/dev/null | sed 's/^v//')"
    major="$(printf '%s' "$version" | cut -d. -f1)"
    minor="$(printf '%s' "$version" | cut -d. -f2)"
    case "$major$minor" in *[!0-9]*|"") major=0; minor=0 ;; esac
    if [ "$major" -lt 2 ] || { [ "$major" -eq 2 ] && [ "$minor" -lt 24 ]; }; then
        problem "Docker Compose ${version:-(unknown version)} is too old; Correlis needs 2.24 or newer." \
            "$install_help"
        compose=""
    fi
}

check_node() {
    if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
        problem "Node.js is not installed. It is needed once, to build the web app." \
            "Install Node.js 20 or newer: https://nodejs.org/ (or your package manager)." \
            "Check with: node --version"
        return
    fi
    major="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
    if [ "$major" -lt 20 ] 2>/dev/null; then
        problem "Node.js $(node --version) is too old; the web app needs Node.js 20 or newer." \
            "Install a newer version: https://nodejs.org/"
    fi
}

# Before starting Correlis's database container: is its host port already answered by
# something else, typically a PostgreSQL installed on this computer? Then `localhost`
# connections would reach that server instead and fail with "password authentication failed".
check_db_port() {
    compose_cmd="$1"
    port="${CORRELIS_DB_PORT:-5432}"
    if [ -n "$($compose_cmd ps -q --status running postgres 2>/dev/null)" ]; then
        # Running, but is it reachable from this computer? A container started while the port
        # was taken can end up with no published port at all (empty PORTS in `docker ps`).
        if [ -z "$($compose_cmd port postgres 5432 2>/dev/null)" ]; then
            problem "Correlis's database container is running but not reachable on port $port" \
                "(\`docker ps\` shows its PORTS column empty). Usually another program, often a" \
                "PostgreSQL installed on this computer, held the port when it started." \
                "See what holds it:  sudo ss -ltnp 'sport = :$port'" \
                "Stop that program (sudo systemctl stop postgresql), then recreate the container:" \
                "  $compose_cmd down && make try"
        fi
        return
    fi
    if python3 -c "import socket, sys; s = socket.socket(); s.settimeout(1); sys.exit(0 if s.connect_ex(('127.0.0.1', $port)) == 0 else 1)" 2>/dev/null; then
        problem "Port $port is already used by another program on this computer, most likely a" \
            "PostgreSQL installed outside Correlis. Correlis's own database needs that port." \
            "See what it is:  sudo ss -ltnp 'sport = :$port'" \
            "Either stop it while you use Correlis:  sudo systemctl stop postgresql" \
            "or give Correlis's database another port (55432 here), keeping the other one running:" \
            "  sed -i 's#@localhost:$port/#@localhost:55432/#' .env && echo CORRELIS_DB_PORT=55432 >> .env"
    fi
}

case "$want" in
    dbport) check_db_port "${2:?usage: $0 dbport <compose command>}" ;;
    docker) check_docker ;;
    node) check_node ;;
    all) check_docker; check_node ;;
    *) say "usage: $0 docker|node|all"; exit 2 ;;
esac

if [ "$problems" -gt 0 ]; then
    say ""
    say "Fix the problem above, then run the command again."
    exit 1
fi
if [ -n "$compose" ]; then
    printf '%s\n' "$compose"
fi
