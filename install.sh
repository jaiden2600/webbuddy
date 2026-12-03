#!/usr/bin/env bash

set -euo pipefail

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

Ok()      { echo -e "${GREEN}[+]${NC} $1"; }
Warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
Section() { echo -e "\n${BLUE}=== $1 ===${NC}"; }

export PATH="$HOME/go/bin:$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
mkdir -p "$HOME/.local/bin"

HAS_GO=false
command -v go &>/dev/null && HAS_GO=true

InstallGo() {
    local Name="$1" Package="$2"
    if command -v "$Name" &>/dev/null; then Ok "$Name"; return; fi
    if ! $HAS_GO; then Warn "$Name  (Go not found - install from https://go.dev/dl/)"; return; fi
    echo -e "    installing $Name..."
    if go install "$Package" 2>/dev/null; then Ok "$Name"
    else Warn "$Name  (install failed)"; fi
}

# Release zip -> ~/.local/bin/findomain
InstallFindomain() {
    if command -v findomain &>/dev/null; then Ok "findomain"; return; fi
    echo -e "    installing findomain..."
    local Archive
    Archive="$(mktemp --suffix=.zip)"
    if curl -sSfL "https://github.com/Findomain/Findomain/releases/latest/download/findomain-linux.zip" -o "$Archive" \
       && python3 -m zipfile -e "$Archive" "$HOME/.local/bin" \
       && chmod +x "$HOME/.local/bin/findomain"; then
        Ok "findomain"
    else
        Warn "findomain  (install failed)"
    fi
    rm -f "$Archive"
}

InstallDalfox() {
    if command -v dalfox &>/dev/null; then Ok "dalfox"; return; fi
    if command -v cargo &>/dev/null; then
        echo -e "    installing dalfox (cargo install dalfox)..."
        if cargo install dalfox &>/dev/null; then Ok "dalfox"; return; fi
        Warn "dalfox  (cargo install failed)"
        return
    fi
    Warn "dalfox  (needs Rust/cargo - install from https://rustup.rs, or grab a binary from https://github.com/hahwul/dalfox/releases)"
}

InstallTrufflehog() {
    if command -v trufflehog &>/dev/null; then Ok "trufflehog"; return; fi
    echo -e "    installing trufflehog..."
    if curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
            | sh -s -- -b "$HOME/.local/bin" 2>/dev/null; then
        Ok "trufflehog"
    else
        Warn "trufflehog  (install failed)"
    fi
}

TOOL_NAMES=(subfinder assetfinder findomain dnsx naabu fingerprintx katana nuclei httpx gowitness ffuf trufflehog dalfox)

# Modules that need each tool
declare -A TOOL_USES=(
    [subfinder]="subdomains-passive"
    [assetfinder]="subdomains-passive"
    [findomain]="subdomains-passive"
    [dnsx]="dns-resolve, dns-bruteforce, dns-permutations, spf-dmarc"
    [naabu]="port-scan (needs libpcap headers to build)"
    [fingerprintx]="port-scan"
    [katana]="web-spider"
    [nuclei]="cve-detection, software-scan, cms-scan, network-scan, parameter-fuzz, technology-detect"
    [httpx]="http-probe"
    [gowitness]="screenshot"
    [ffuf]="dirscan*, api-fuzz*, wordpress-fuzz, subdomains-active"
    [trufflehog]="javascript-analysis"
    [dalfox]="dalfox (needs Rust/cargo)"
)

InstallTool() {
    case "$1" in
        subfinder) InstallGo subfinder github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest ;;
        assetfinder) InstallGo assetfinder github.com/tomnomnom/assetfinder@latest ;;
        findomain) InstallFindomain ;;
        dnsx) InstallGo dnsx github.com/projectdiscovery/dnsx/cmd/dnsx@latest ;;
        naabu) InstallGo naabu github.com/projectdiscovery/naabu/v2/cmd/naabu@latest ;;
        fingerprintx) InstallGo fingerprintx github.com/praetorian-inc/fingerprintx/cmd/fingerprintx@latest ;;
        katana) InstallGo katana github.com/projectdiscovery/katana/cmd/katana@latest ;;
        nuclei) InstallGo nuclei github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest ;;
        httpx) InstallGo httpx github.com/projectdiscovery/httpx/cmd/httpx@latest ;;
        gowitness) InstallGo gowitness github.com/sensepost/gowitness/v3@latest ;;
        ffuf) InstallGo ffuf github.com/ffuf/ffuf/v2@latest ;;
        trufflehog) InstallTrufflehog ;;
        dalfox) InstallDalfox ;;
    esac
}

# Numbers and ranges ("1 3 5-7", commas allowed) -> SELECTED_TOOLS
ParseSelection() {
    local Count=${#TOOL_NAMES[@]} Token Start End Index
    local -a Tokens
    local -A Seen=()
    SELECTED_TOOLS=()
    read -ra Tokens <<< "${1//,/ }"
    for Token in "${Tokens[@]}"; do
        if [[ $Token =~ ^([0-9]+)-([0-9]+)$ ]]; then
            Start=$((10#${BASH_REMATCH[1]})) End=$((10#${BASH_REMATCH[2]}))
        elif [[ $Token =~ ^[0-9]+$ ]]; then
            Start=$((10#$Token)) End=$Start
        else
            Warn "ignoring '$Token' (not a number or range)"
            continue
        fi
        if ((Start > End)); then Warn "ignoring '$Token' (range runs backwards)"; continue; fi
        for ((Index = Start; Index <= End; Index++)); do
            if ((Index < 1 || Index > Count)); then Warn "ignoring $Index (no such tool)"; continue; fi
            if [ -z "${Seen[$Index]:-}" ]; then
                Seen[$Index]=1
                SELECTED_TOOLS+=("${TOOL_NAMES[Index - 1]}")
            fi
        done
    done
}

ChooseTools() {
    SELECTED_TOOLS=()
    # Non-interactive runs install everything
    if [ ! -t 0 ]; then SELECTED_TOOLS=("${TOOL_NAMES[@]}"); return; fi
    Section "External tools"
    local Index Name Status Choice Picks
    for Index in "${!TOOL_NAMES[@]}"; do
        Name="${TOOL_NAMES[Index]}"
        Status=""
        if command -v "$Name" &>/dev/null; then Status=" ${GREEN}(installed)${NC}"; fi
        printf "  %2d) %-13s %s%b\n" $((Index + 1)) "$Name" "${TOOL_USES[$Name]}" "$Status"
    done
    if ! $HAS_GO; then Warn "Go not found - Go-based tools will be skipped (https://go.dev/dl/)"; fi
    while true; do
        read -rp "Install [a]ll, [s]elect, or [n]one? [a] " Choice || Choice="n"
        case "${Choice,,}" in
            ""|a|all) SELECTED_TOOLS=("${TOOL_NAMES[@]}"); return ;;
            n|none) return ;;
            s|select)
                read -rp "Tool numbers (e.g. 1 3 5-7): " Picks || Picks=""
                ParseSelection "$Picks"
                if ((${#SELECTED_TOOLS[@]})); then return; fi
                Warn "nothing selected"
                ;;
            *) Warn "answer a, s or n" ;;
        esac
    done
}

# Defaults to yes; non-interactive runs answer yes
AskYesNo() {
    local Answer
    if [ ! -t 0 ]; then return 0; fi
    read -rp "$1 [Y/n] " Answer || return 1
    case "${Answer,,}" in
        ""|y|yes) return 0 ;;
        *) return 1 ;;
    esac
}

ChooseTools
SHOULD_DOWNLOAD_WORDLISTS=false
if AskYesNo "Download wordlists into ~/.webbuddy/wordlists?"; then SHOULD_DOWNLOAD_WORDLISTS=true; fi

Section "Installing tools"

if ((${#SELECTED_TOOLS[@]} == 0)); then Warn "no tools selected - re-run ./install.sh to add them later"; fi
for Name in "${SELECTED_TOOLS[@]}"; do InstallTool "$Name"; done

# nuclei modules need templates
if [[ " ${SELECTED_TOOLS[*]} " == *" nuclei "* ]] && command -v nuclei &>/dev/null; then
    echo -e "    updating nuclei templates..."
    if nuclei -update-templates -silent &>/dev/null; then Ok "nuclei templates"
    else Warn "nuclei templates  (update failed - run 'nuclei -update-templates')"; fi
fi

Section "Wordlists"

# Modules check ~/.webbuddy/wordlists/NAME before fetching
WORDLIST_DIRECTORY="$HOME/.webbuddy/wordlists"
mkdir -p "$WORDLIST_DIRECTORY"

InstallWordlist() {
    local Name="$1" Url="$2"
    local Destination="$WORDLIST_DIRECTORY/$Name"
    if [ -s "$Destination" ]; then Ok "wordlist $Name"; return; fi
    echo -e "    downloading wordlist $Name..."
    if curl -sSfL "$Url" -o "$Destination.tmp" && mv "$Destination.tmp" "$Destination"; then Ok "wordlist $Name"
    else rm -f "$Destination.tmp"; Warn "wordlist $Name  (download failed)"; fi
}

if $SHOULD_DOWNLOAD_WORDLISTS; then
    InstallWordlist quickhits.txt                   "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Discovery/Web-Content/quickhits.txt"
    InstallWordlist onelistforall-micro.txt         "https://raw.githubusercontent.com/six2dez/OneListForAll/refs/heads/main/onelistforallmicro.txt"
    InstallWordlist leaky-paths.txt                 "https://raw.githubusercontent.com/ayoubfathi/leaky-paths/refs/heads/main/leaky-paths.txt"
    InstallWordlist wordpress.fuzz.txt              "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Discovery/Web-Content/CMS/wordpress.fuzz.txt"
    InstallWordlist subdomains-top1million-5000.txt "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt"
    InstallWordlist permutations-list.txt           "https://gist.githubusercontent.com/six2dez/ffc2b14d283e8f8eff6ac83e20a3c4b4/raw/8f9fa10e35ddc5f3ef4496b72da5c5cad3f230bf/permutations_list.txt"
    InstallWordlist burp-parameter-names.txt        "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Discovery/Web-Content/burp-parameter-names.txt"
    InstallWordlist graphql-seclists.txt            "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/graphql.txt"
    InstallWordlist api-endpoints.txt               "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Discovery/Web-Content/api/api-endpoints.txt"
    InstallWordlist api-objects.txt                 "https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Discovery/Web-Content/api/objects.txt"
    InstallWordlist buckets.txt                     "https://raw.githubusercontent.com/koaj/aws-s3-bucket-wordlist/master/list.txt"
    InstallWordlist jwt-secrets.txt                 "https://raw.githubusercontent.com/wallarm/jwt-secrets/master/jwt.secrets.list"
else
    Warn "skipped - modules download the wordlists they need on first use"
fi

Section "User config (profiles + report templates)"

# Empty on purpose; files here add to or override the built-ins
mkdir -p "$HOME/.webbuddy/profiles" "$HOME/.webbuddy/report_templates" "$HOME/.webbuddy/modules"
Ok "~/.webbuddy/{profiles,report_templates,modules} ready (add your own; built-ins load from the package)"

Section "Web Buddy package"

SCRIPT_DIRECTORY="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PipScriptsDirectory() {
    if [ -n "${VIRTUAL_ENV:-}" ]; then
        python3 -c "import sysconfig; print(sysconfig.get_path('scripts'))"
    else
        python3 -c "import site, os
base = site.getuserbase()
print(os.path.join(base, 'Scripts') if os.name == 'nt' else os.path.join(base, 'bin'))"
    fi
}

# Persist PATH additions across shells
PersistPath() {
    local Directory="$1"
    case ":$PATH:" in *":$Directory:"*) ;; *) export PATH="$Directory:$PATH" ;; esac
    local Marker="# webbuddy: added by install.sh"
    local Line="export PATH=\"$Directory:\$PATH\"  $Marker"
    for Rc in "$HOME/.bashrc" "$HOME/.zshrc" "$HOME/.profile"; do
        [ -f "$Rc" ] || continue
        grep -qF "$Marker" "$Rc" 2>/dev/null && continue
        printf '\n%s\n' "$Line" >> "$Rc"
    done
}

PersistPath "$HOME/go/bin"
PersistPath "$HOME/.local/bin"

if command -v python3 &>/dev/null; then
    echo -e "    installing webbuddy (editable)..."
    INSTALL_ARGUMENTS=(-e "$SCRIPT_DIRECTORY")
    if [ -z "${VIRTUAL_ENV:-}" ]; then INSTALL_ARGUMENTS=(--user "${INSTALL_ARGUMENTS[@]}"); fi
    if python3 -m pip install "${INSTALL_ARGUMENTS[@]}" &>/dev/null \
       || python3 -m pip install "${INSTALL_ARGUMENTS[@]}" --break-system-packages &>/dev/null; then
        ScriptsDirectory="$(PipScriptsDirectory 2>/dev/null || true)"
        if [ -n "$ScriptsDirectory" ]; then PersistPath "$ScriptsDirectory"; fi
        if command -v webbuddy &>/dev/null; then
            Ok "webbuddy  ($(command -v webbuddy))"
        else
            Ok "webbuddy  (installed -> $ScriptsDirectory)"
            Warn "open a new shell (or: source ~/.bashrc) so PATH picks up webbuddy"
        fi
    else
        Warn "webbuddy  (run manually: python3 -m pip install -e \"$SCRIPT_DIRECTORY\")"
    fi
else
    Warn "webbuddy  (python3 not found)"
fi
