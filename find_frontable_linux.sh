#!/usr/bin/env bash
# find_frontable_linux.sh — colour-log, parallel ASN scanner (Linux Bash)

set -euo pipefail

# Initialize LOGLEVEL with a default value
LOGLEVEL=info

######################## 2 · colour logger ####################################
if command -v tput >/dev/null; then
  NONE=$(tput sgr0);   RED=$(tput setaf 1);  GREEN=$(tput setaf 2)
  YELLOW=$(tput setaf 3); CYAN=$(tput setaf 6); GRAY=$(tput setaf 7)
else                                   # fallback ANSI if TERM is dumb
  NONE=$'\033[0m'; RED=$'\033[31m'; GREEN=$'\033[32m'
  YELLOW=$'\033[33m'; CYAN=$'\033[36m'; GRAY=$'\033[37m'
fi

level_val() { case $1 in debug)echo 0;; info)echo 1;; warn)echo 2;; error)echo 3;;
               success)echo 1;; *)echo 99;; esac; }

log() {                                # usage: log <level> <message>
  local lvl=$1; shift
  local need=$(level_val "$lvl") cur=$(level_val "$LOGLEVEL")
  (( need<cur )) && return
  local ts=$(date '+%F %T')
  local colour=$NONE
  case $lvl in debug) colour=$GRAY;; info) colour=$CYAN;;
       warn) colour=$YELLOW;; error) colour=$RED;; success) colour=$GREEN;; esac
  printf '%s%s %-7s%s : %s\n' "$colour" "$ts" "${lvl^^}" "$NONE" "$*"
}


######################## 3 · Ctrl-C handling ##################################
cleanup() {
  log info "🛑  Interrupt — stopping masscan and xray…"
  sudo pkill -2 -f /masscan 2>/dev/null || true
  if [[ "${TESTING_MODE:-}" == "stage1+2" ]]; then
    pkill -f xray 2>/dev/null || true
  fi
  # Only remove WORKDIR, not the entire output directory
  rm -rf "$WORKDIR"
  exit 1
}
trap cleanup INT TERM

######################## 0 · option parsing ###################################
POSITIONAL=()
while (( $# )); do
  case "$1" in
    --log=*) LOGLEVEL="${1#*=}" ; shift ;;
    --log)   LOGLEVEL="$2"      ; shift 2 ;;
    --)      shift; break ;;
    --*)     echo "Unknown option: $1" ; exit 1 ;;
    *)       POSITIONAL+=("$1") ; shift ;;
  esac
done
set -- "${POSITIONAL[@]}"

######################## 1 · globals ##########################################
RATE="${RATE:-50000}"
CORES=$(nproc 2>/dev/null || echo 2) # Use nproc for Linux
# For network I/O operations, we can use more parallel processes than CPU cores
# This is especially helpful on low-core VPS machines
if (( CORES <= 2 )); then
  PARALLEL_JOBS=20  # Use 20 parallel jobs on low-core machines
elif (( CORES <= 4 )); then
  PARALLEL_JOBS=30  # Use 30 parallel jobs on quad-core machines
else
  PARALLEL_JOBS=$((CORES * 8))  # Use 8x CPU cores on higher-end machines
fi

WORKDIR="$(mktemp -d)"
CIDRS="$WORKDIR/scan.cidrs" # Generic name since it might be multiple ASNs
SCAN="$WORKDIR/scan.scan"
OUTFILE="$WORKDIR/frontable.txt"  # Initialize with temporary paths
LOGFILE="$WORKDIR/frontable.log" # Initialize with temporary paths

# Interactive protocol selection
PROTOCOL_TYPE=""
while true; do
  echo ""
  printf "${GREEN}🔌 Select the target protocol:${NONE}\n"
  printf "${CYAN}  1) ${GREEN}WebSocket (WS)${CYAN} - Traditional WebSocket connections${NONE}\n"
  printf "${CYAN}  2) ${GREEN}XHTTP${CYAN} - HTTP/2 multiplexing protocol${NONE}\n"
  echo ""
  
  read -p "Your choice (1-2): " PROTOCOL_CHOICE
  
  case "$PROTOCOL_CHOICE" in
    1)
      PROTOCOL_TYPE="ws"
      log info "${GREEN}Selected: WebSocket (WS) protocol"
      break
      ;;
    2)
      PROTOCOL_TYPE="xhttp"
      log info "${GREEN}Selected: XHTTP protocol"
      break
      ;;
    *)
      log warn "Invalid selection. Please enter 1 or 2."
      ;;
  esac
done

# Function to extract domain info from Xray config
extract_domain_from_xray_config() {
  local config_url="$1"
  local protocol=$(echo "$config_url" | sed -E 's|^([^:]+)://.*|\1|')
  
  case "$protocol" in
    vless|trojan)
      # Extract domain and port
      local address=$(echo "$config_url" | sed -E 's|^[^:]+://[^@]*@([^:/]+).*|\1|')
      local port=$(echo "$config_url" | sed -E 's|^[^:]+://[^@]*@[^:/]+:([0-9]+).*|\1|')
      
      # Extract path from query parameters
      local query_part=$(echo "$config_url" | sed -E 's|^[^?]*\?(.*)|\1|')
      local path=$(echo "$query_part" | grep -oE 'path=([^&]*)' | cut -d= -f2 | sed 's/%2F/\//g' || echo "/")
      
      # Construct the decoy URL
      if [[ "$port" == "443" ]]; then
        DECOY_FULL_URL="https://$address$path"
      elif [[ "$port" == "80" ]]; then
        DECOY_FULL_URL="http://$address$path"
      else
        DECOY_FULL_URL="https://$address:$port$path"
      fi
      
      log info "${CYAN}Extracted domain info: ${GREEN}$address:$port${CYAN} → ${YELLOW}$path${NONE}"
      return 0
      ;;
      
    vmess)
      # For vmess, decode base64 and extract info
      local decoded=$(echo "$config_url" | sed 's|^vmess://||' | base64 -d 2>/dev/null)
      if [[ -n "$decoded" ]]; then
        local address=$(echo "$decoded" | jq -r '.add // empty' 2>/dev/null)
        local port=$(echo "$decoded" | jq -r '.port // empty' 2>/dev/null)
        local path=$(echo "$decoded" | jq -r '.path // "/"' 2>/dev/null)
        
        if [[ -n "$address" && -n "$port" ]]; then
          if [[ "$port" == "443" ]]; then
            DECOY_FULL_URL="https://$address$path"
          elif [[ "$port" == "80" ]]; then
            DECOY_FULL_URL="http://$address$path"
          else
            DECOY_FULL_URL="https://$address:$port$path"
          fi
          
          log info "${CYAN}Extracted domain info: ${GREEN}$address:$port${CYAN} → ${YELLOW}$path${NONE}"
          return 0
        fi
      fi
      log error "Failed to decode vmess config or extract domain info"
      return 1
      ;;
      
    *)
      log error "Unsupported protocol for domain extraction: $protocol"
      return 1
      ;;
  esac
}

# Interactive testing mode selection
TESTING_MODE=""
XRAY_CONFIG=""
while true; do
  echo ""
  printf "${GREEN}🧪 Select testing mode:${NONE}\n"
  printf "${CYAN}  1) ${GREEN}Stage 1 Only${CYAN} - Domain fronting scan only${NONE}\n"
  printf "${CYAN}  2) ${GREEN}Stage 1 + Stage 2${CYAN} - Domain fronting + Xray clean IP testing${NONE}\n"
  echo ""
  
  read -p "Your choice (1-2): " MODE_CHOICE
  
  case "$MODE_CHOICE" in
    1)
      TESTING_MODE="stage1"
      log info "${GREEN}Selected: Stage 1 only (Domain fronting scan)"
      break
      ;;
    2)
      TESTING_MODE="stage1+2"
      log info "${GREEN}Selected: Stage 1 + Stage 2 (With Xray testing)"
      
      # Get Xray config and extract domain info
      while true; do
        echo ""
        printf "${GREEN}🔧 Xray Configuration for Stage 2 Testing:${NONE}\n"
        printf "${CYAN}Please enter your Xray config URL. The domain will be extracted automatically.${NONE}\n"
        printf "${CYAN}Examples:${NONE}\n"
        printf "${GRAY}  • vless://uuid@domain:port?encryption=none&security=tls&sni=domain&type=ws&host=domain&path=/path${NONE}\n"
        printf "${GRAY}  • vmess://base64config${NONE}\n"
        printf "${GRAY}  • trojan://password@domain:port?security=tls&sni=domain&type=ws&host=domain&path=/path${NONE}\n"
        echo ""
        
        read -p "Enter your Xray config URL: " USER_XRAY_CONFIG
        if [[ -n "$USER_XRAY_CONFIG" ]]; then
          # Basic validation - check if it looks like a valid config URL
          if [[ "$USER_XRAY_CONFIG" =~ ^(vless|vmess|trojan|ss|shadowsocks):// ]]; then
            XRAY_CONFIG="$USER_XRAY_CONFIG"
            
            # Extract domain information from Xray config
            extract_domain_from_xray_config "$XRAY_CONFIG"
            if [[ $? -eq 0 ]]; then
              log info "${GREEN}Xray config accepted and domain extracted for testing"
              break
            else
              log warn "Failed to extract domain from config. Please check the format."
            fi
          else
            log warn "Invalid config format. Please enter a valid vless://, vmess://, trojan://, or ss:// URL."
          fi
        else
          log warn "Xray config cannot be empty. Please try again."
        fi
      done
      break
      ;;
    *)
      log warn "Invalid selection. Please enter 1 or 2."
      ;;
  esac
done

# For Stage 1 only, get domain manually
if [[ "$TESTING_MODE" == "stage1" ]]; then
  while true; do
    read -p "Enter the full decoy URL (e.g., https://test.something.something/ws?xxx): " USER_INPUT_URL
    if [[ -n "$USER_INPUT_URL" ]]; then
      DECOY_FULL_URL="$USER_INPUT_URL"
      break
    else
      log warn "Decoy URL cannot be empty. Please try again."
    fi
  done
fi

# Extract hostname and path from the full URL
DECOY_HOST=$(echo "$DECOY_FULL_URL" | sed -E 's|^https?://([^/]+).*|\1|')
DECOY_PATH=$(echo "$DECOY_FULL_URL" | sed -E 's|^https?://[^/]+(/.*)|\1|')
DECOY_PATH=${DECOY_PATH:-/} # Default to / if path is empty

# Extract port from URL or use default
if [[ "$DECOY_FULL_URL" =~ ^https://[^:/]+:([0-9]+) ]]; then
  DECOY_PORT="${BASH_REMATCH[1]}"
elif [[ "$DECOY_FULL_URL" =~ ^http://[^:/]+:([0-9]+) ]]; then
  DECOY_PORT="${BASH_REMATCH[1]}"
elif [[ "$DECOY_FULL_URL" =~ ^https:// ]]; then
  DECOY_PORT="443"  # Default HTTPS port
elif [[ "$DECOY_FULL_URL" =~ ^http:// ]]; then
  DECOY_PORT="80"   # Default HTTP port
else
  DECOY_PORT="443"  # Fallback default
fi

# Remove port from hostname if it was included
DECOY_HOST=$(echo "$DECOY_HOST" | sed -E 's|:[0-9]+$||')

log info "🎯 Target: ${GREEN}$DECOY_HOST:$DECOY_PORT${NONE} → ${YELLOW}$DECOY_PATH${NONE}"

# Interactive input for Internet Provider Name
INTERNET_PROVIDER=""
while true; do
  read -p "Enter a name for the Internet Provider (e.g., MyISP or Cloudflare): " USER_INPUT_PROVIDER
  if [[ -n "$USER_INPUT_PROVIDER" ]]; then
    # Sanitize the provider name for use in file paths
    INTERNET_PROVIDER=$(echo "$USER_INPUT_PROVIDER" | tr -cd '[:alnum:]_-')
    if [[ -z "$INTERNET_PROVIDER" ]]; then
      log warn "Sanitized provider name is empty. Please use alphanumeric, underscore, or hyphen characters."
    else
      break
    fi
  else
    log warn "Internet Provider Name cannot be empty. Please try again."
  fi
done

# Create the output directory based on provider name
OUTPUT_DIR="$(pwd)/output/$INTERNET_PROVIDER"
mkdir -p "$OUTPUT_DIR"

# Interactive ASN Selection
log info "🔍 Loading ASN database..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readarray -t ALL_ASNS < <(python3 "$SCRIPT_DIR/py/checker.py")

if [[ ${#ALL_ASNS[@]} -eq 0 ]]; then
  log error "No ASNs found in $SCRIPT_DIR/py/ASNs.json. Please ensure the file exists and is correctly formatted."
  exit 1
fi

# Define popular ASNs (most commonly used for domain fronting)
POPULAR_ASNS=(
  "AS13335 Cloudflare, Inc."
  "AS16509 Amazon.com, Inc."
  "AS15169 Google LLC"
  "AS8075 Microsoft Corporation"
  "AS32934 Facebook, Inc."
  "AS20940 Akamai International B.V."
  "AS2906 Netflix, Inc."
  "AS16625 Akamai Technologies, Inc."
  "AS54113 Fastly"
  "AS19527 Google LLC"
  "AS14618 Amazon.com, Inc."
  "AS396982 Google LLC"
  "AS8987 Amazon Data Services UK"
  "AS16591 Google Fiber Inc."
  "AS36040 YouTube LLC"
)

# Filter popular ASNs that actually exist in our data
AVAILABLE_POPULAR=()
for popular in "${POPULAR_ASNS[@]}"; do
  for asn in "${ALL_ASNS[@]}"; do
    if [[ "$asn" == "$popular" ]]; then
      AVAILABLE_POPULAR+=("$asn")
      break
    fi
  done
done

ASN_INPUT=""
# Main ASN list pagination
page_size=20
current_page=1
total_pages=$(( (${#ALL_ASNS[@]} + page_size - 1) / page_size ))

while true; do
  echo ""
  printf "${GREEN}🌐 ASN List (Page ${YELLOW}$current_page${GREEN}/${YELLOW}$total_pages${GREEN}):${NONE}\n"
  
  # Calculate start and end indices for current page
  start_idx=$(( (current_page - 1) * page_size ))
  end_idx=$(( start_idx + page_size - 1 ))
  if (( end_idx >= ${#ALL_ASNS[@]} )); then
    end_idx=$(( ${#ALL_ASNS[@]} - 1 ))
  fi
  
  # Display current page results
  for i in $(seq $start_idx $end_idx); do
    display_num=$(( i + 1 ))
    asn="${ALL_ASNS[$i]}"
    
    # Highlight popular ASNs
    is_popular=false
    for popular in "${AVAILABLE_POPULAR[@]}"; do
      if [[ "$asn" == "$popular" ]]; then
        is_popular=true
        break
      fi
    done
    
    if [[ "$is_popular" == true ]]; then
      printf "${CYAN}  %d) ${GREEN}%s ${YELLOW}🔥${NONE}\n" "$display_num" "$asn"
    else
      printf "${CYAN}  %d) ${GREEN}%s${NONE}\n" "$display_num" "$asn"
    fi
  done
  
  echo ""
  printf "${YELLOW}Navigation:${NONE}\n"
  if (( current_page > 1 )); then
    printf "${CYAN}  • Type ${GREEN}'p'${CYAN} for previous page${NONE}\n"
  fi
  if (( current_page < total_pages )); then
    printf "${CYAN}  • Type ${GREEN}'n'${CYAN} for next page${NONE}\n"
  fi
  if (( total_pages > 1 )); then
    printf "${CYAN}  • Type ${GREEN}'l'${CYAN} for last page${NONE}\n"
    printf "${CYAN}  • Type ${GREEN}'g'${CYAN} followed by page number (e.g., 'g3') to go to specific page${NONE}\n"
  fi
  printf "${CYAN}  • Enter ${GREEN}1-${#ALL_ASNS[@]}${CYAN} to select an ASN${NONE}\n"
  printf "${CYAN}  • Type ${GREEN}'search'${CYAN} to search ASNs by keyword${NONE}\n"
  echo ""
  
  read -p "Your choice: " SELECTION
  
  # Handle navigation
  if [[ "$SELECTION" == "n" ]] && (( current_page < total_pages )); then
    current_page=$((current_page + 1))
  elif [[ "$SELECTION" == "p" ]] && (( current_page > 1 )); then
    current_page=$((current_page - 1))
  elif [[ "$SELECTION" == "l" ]] && (( total_pages > 1 )); then
    current_page=$total_pages
  elif [[ "$SELECTION" =~ ^g([0-9]+)$ ]]; then
    target_page="${BASH_REMATCH[1]}"
    if (( target_page >= 1 && target_page <= total_pages )); then
      current_page=$target_page
    else
      printf "${RED}Invalid page number. Please enter a page between 1 and $total_pages.${NONE}\n"
      read -p "Press Enter to continue..."
    fi
  elif [[ "$SELECTION" =~ ^[0-9]+$ ]] && (( SELECTION > 0 && SELECTION <= ${#ALL_ASNS[@]} )); then
    # Extract just the ASN ID
    ASN_INPUT=$(echo "${ALL_ASNS[$((SELECTION-1))]}" | awk '{print $1}')
    log info "${GREEN}Selected: ${ALL_ASNS[$((SELECTION-1))]}"
    break
  elif [[ "$SELECTION" == "search" ]]; then
    # Enter search mode
    while true; do
      echo ""
      read -p "🔍 Enter keywords to search ASNs (or 'back' to return): " SEARCH_TERM
      
      if [[ "$SEARCH_TERM" == "back" ]]; then
        break  # Go back to main menu
      elif [[ -z "$SEARCH_TERM" ]]; then
        log warn "Please enter a search term."
        continue
      fi
      
      # Search for matching ASNs (case-insensitive)
      SEARCH_RESULTS=()
      for asn in "${ALL_ASNS[@]}"; do
        if [[ "${asn,,}" == *"${SEARCH_TERM,,}"* ]]; then
          SEARCH_RESULTS+=("$asn")
        fi
      done
      
      if [[ ${#SEARCH_RESULTS[@]} -eq 0 ]]; then
        log warn "No ASNs found matching '$SEARCH_TERM'. Try different keywords."
        continue
      fi
      
      # Pagination for search results
      search_page_size=20
      search_current_page=1
      search_total_pages=$(( (${#SEARCH_RESULTS[@]} + search_page_size - 1) / search_page_size ))
      
      while true; do
        echo ""
        printf "${GREEN}Found ${#SEARCH_RESULTS[@]} ASNs matching '${YELLOW}$SEARCH_TERM${GREEN}' (Page ${YELLOW}$search_current_page${GREEN}/${YELLOW}$search_total_pages${GREEN}):${NONE}\n"
        
        # Calculate start and end indices for current page
        search_start_idx=$(( (search_current_page - 1) * search_page_size ))
        search_end_idx=$(( search_start_idx + search_page_size - 1 ))
        if (( search_end_idx >= ${#SEARCH_RESULTS[@]} )); then
          search_end_idx=$(( ${#SEARCH_RESULTS[@]} - 1 ))
        fi
        
        # Display current page results
        for i in $(seq $search_start_idx $search_end_idx); do
          search_display_num=$(( i + 1 ))
          printf "${CYAN}  %d) ${GREEN}%s${NONE}\n" "$search_display_num" "${SEARCH_RESULTS[$i]}"
        done
        
        # Show navigation options
        echo ""
        printf "${YELLOW}Navigation:${NONE}\n"
        if (( search_current_page > 1 )); then
          printf "${CYAN}  • Type ${GREEN}'p'${CYAN} for previous page${NONE}\n"
        fi
        if (( search_current_page < search_total_pages )); then
          printf "${CYAN}  • Type ${GREEN}'n'${CYAN} for next page${NONE}\n"
        fi
        if (( search_total_pages > 1 )); then
          printf "${CYAN}  • Type ${GREEN}'l'${CYAN} for last page${NONE}\n"
          printf "${CYAN}  • Type ${GREEN}'g'${CYAN} followed by page number (e.g., 'g3') to go to specific page${NONE}\n"
        fi
        printf "${CYAN}  • Enter ${GREEN}1-${#SEARCH_RESULTS[@]}${CYAN} to select an ASN${NONE}\n"
        printf "${CYAN}  • Type ${GREEN}'refine'${CYAN} to search again${NONE}\n"
        printf "${CYAN}  • Type ${GREEN}'back'${CYAN} to return to main menu${NONE}\n"
        
        read -p "Your choice: " SEARCH_SELECTION
        
        if [[ "$SEARCH_SELECTION" == "back" ]]; then
          break  # Go back to main menu
        elif [[ "$SEARCH_SELECTION" == "refine" ]]; then
          break  # Search again
        elif [[ "$SEARCH_SELECTION" == "n" ]] && (( search_current_page < search_total_pages )); then
          search_current_page=$((search_current_page + 1))
        elif [[ "$SEARCH_SELECTION" == "p" ]] && (( search_current_page > 1 )); then
          search_current_page=$((search_current_page - 1))
        elif [[ "$SEARCH_SELECTION" == "l" ]] && (( search_total_pages > 1 )); then
          search_current_page=$search_total_pages
        elif [[ "$SEARCH_SELECTION" =~ ^g([0-9]+)$ ]]; then
          search_target_page="${BASH_REMATCH[1]}"
          if (( search_target_page >= 1 && search_target_page <= search_total_pages )); then
            search_current_page=$search_target_page
          else
            printf "${RED}Invalid page number. Please enter a page between 1 and $search_total_pages.${NONE}\n"
            read -p "Press Enter to continue..."
          fi
        elif [[ "$SEARCH_SELECTION" =~ ^[0-9]+$ ]] && (( SEARCH_SELECTION > 0 && SEARCH_SELECTION <= ${#SEARCH_RESULTS[@]} )); then
          # Extract just the ASN ID
          ASN_INPUT=$(echo "${SEARCH_RESULTS[$((SEARCH_SELECTION-1))]}" | awk '{print $1}')
          log info "${GREEN}Selected: ${SEARCH_RESULTS[$((SEARCH_SELECTION-1))]}"
          break 2  # Break out of both search loop and main loop
        else
          log warn "Invalid selection. Please try again."
        fi
      done
    done
    # Check if ASN was selected during search
    if [[ -n "$ASN_INPUT" ]]; then
      break  # Exit main loop
    fi
  else
    log warn "Invalid selection. Please try again."
  fi
done

OUTFILE="$OUTPUT_DIR/frontable-$ASN_INPUT-$(date +%F).txt"
LOGFILE="$OUTPUT_DIR/frontable-$ASN_INPUT-$(date +%F).log"
# PATH variable removed; install.sh handles it

# Now that LOGFILE is set, redirect all output to log file
exec > >(tee -a "$LOGFILE") 2>&1

# Activate debug mode after logging setup is complete
[[ $LOGLEVEL == debug ]] && set -x

######################## 4 · Dependency helper (Linux) ######################
# Dependency checks moved to install.sh
# Auto-install Xray for Stage 2 testing
install_xray() {
  if command -v xray >/dev/null 2>&1; then
    log info "✓ Xray already installed"
    return 0
  fi
  
  log info "🔧 Installing Xray..."
  
  # Create temporary directory for Xray installation
  local xray_temp_dir=$(mktemp -d)
  cd "$xray_temp_dir"
  
  # Detect architecture
  local arch
  case "$(uname -m)" in
    x86_64) arch="64" ;;
    i386|i686) arch="32" ;;
    armv7l) arch="arm32-v7a" ;;
    aarch64|arm64) arch="arm64-v8a" ;;
    *) 
      log error "❌ Unsupported architecture: $(uname -m)"
      return 1
      ;;
  esac
  
  # Download and install Xray
  local xray_url="https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-${arch}.zip"
  
  if command -v wget >/dev/null 2>&1; then
    wget -q "$xray_url" -O xray.zip
  elif command -v curl >/dev/null 2>&1; then
    curl -sL "$xray_url" -o xray.zip
  else
    log error "❌ Neither wget nor curl found. Please install one of them."
    return 1
  fi
  
  if [[ ! -f xray.zip ]]; then
    log error "❌ Failed to download Xray"
    return 1
  fi
  
  # Extract and install
  unzip -q xray.zip
  sudo mv xray /usr/local/bin/
  sudo chmod +x /usr/local/bin/xray
  
  # Cleanup
  cd - >/dev/null
  rm -rf "$xray_temp_dir"
  
  # Verify installation
  if command -v xray >/dev/null 2>&1; then
    log info "✅ Xray installed successfully"
    return 0
  else
    log error "❌ Failed to install Xray"
    return 1
  fi
}

######################## 5 · dependency check #################################
# Install jq for JSON processing (needed for vmess configs in Stage 2)
if [[ "$TESTING_MODE" == "stage1+2" ]] && ! command -v jq >/dev/null 2>&1; then
  log info "🔧 Installing jq..."
  if command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update >/dev/null && sudo apt-get install -y jq >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    sudo dnf install -y jq >/dev/null
  elif command -v yum >/dev/null 2>&1; then
    sudo yum install -y jq >/dev/null
  else
    log error "❌ jq not found. Please install it manually using your distribution's package manager."
    exit 1
  fi
fi

# Install unzip if needed for Xray installation
if [[ "$TESTING_MODE" == "stage1+2" ]] && ! command -v unzip >/dev/null 2>&1; then
  log info "🔧 Installing unzip..."
  if command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update >/dev/null && sudo apt-get install -y unzip >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    sudo dnf install -y unzip >/dev/null
  elif command -v yum >/dev/null 2>&1; then
    sudo yum install -y unzip >/dev/null
  fi
fi

# Install Xray for Stage 2 testing
if [[ "$TESTING_MODE" == "stage1+2" ]]; then
  install_xray
fi

######################## 6 · fetch routed prefixes ############################
log info "${CYAN}📡 Fetching prefixes for ${GREEN}$ASN_INPUT${CYAN}..."
python3 "$SCRIPT_DIR/py/checker.py" "$ASN_INPUT" > "$CIDRS"

log info "${GREEN}Found ${YELLOW}$(wc -l <"$CIDRS")${GREEN} CIDR ranges"

######################## 7 · masscan port scan ###################################
log info "${CYAN}🚀 Scanning port ${GREEN}$DECOY_PORT${CYAN} ${GRAY}(rate: ${YELLOW}${RATE}pps${GRAY})${CYAN}..."
sudo -p "masscan needs root → " \
     masscan -iL "$CIDRS" -p"$DECOY_PORT" --rate "$RATE" --banners -oL "$SCAN"

grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' "$SCAN" | sort -u > "$SCAN.ips"
log info "${GREEN}Found ${YELLOW}$(wc -l <"$SCAN.ips")${GREEN} hosts with port ${YELLOW}$DECOY_PORT${GREEN} open"

######################## 8 · parallel TLS probe ###############################
log info "${CYAN}🔍 Testing IPs for ${GREEN}$PROTOCOL_TYPE${CYAN} domain fronting ${GRAY}(${YELLOW}${PARALLEL_JOBS}${GRAY} parallel jobs)${CYAN}..."
: > "$OUTFILE"

probe_one() {                           # $1 = IP address
  local ip=$1
  
  # First check TLS handshake
  if timeout 4 openssl s_client -connect "$ip:$DECOY_PORT" -servername "$DECOY_HOST" \
         < /dev/null 2>/dev/null | grep -q "Server certificate"; then
    
    # Protocol-specific testing
    if [[ "$PROTOCOL_TYPE" == "ws" ]]; then
      # WebSocket test - expect "Bad Request" for non-WebSocket HTTP requests
      if timeout 4 curl --resolve "$DECOY_HOST:$DECOY_PORT:$ip" "$DECOY_FULL_URL" 2>/dev/null | grep -q "Bad Request"; then
        echo "$ip" >> "$OUTFILE"
        log info "${GREEN}✔︎ $ip ${GRAY}(WebSocket fronting works)"
      else
        log info "${RED}✘ $ip ${GRAY}(TLS OK, but WebSocket test failed)"
      fi
    elif [[ "$PROTOCOL_TYPE" == "xhttp" ]]; then
      # XHTTP test - more comprehensive detection
      local curl_output=$(timeout 6 curl -s -w "HTTPCODE:%{http_code}|TIME:%{time_total}|SIZE:%{size_download}" \
                         --http2 --resolve "$DECOY_HOST:$DECOY_PORT:$ip" \
                         -H "Host: $DECOY_HOST" \
                         -H "User-Agent: Chrome/120.0.0.0" \
                         -H "Accept: */*" \
                         -H "Accept-Encoding: gzip, deflate, br" \
                         "$DECOY_FULL_URL" 2>&1 || echo "ERROR")
      
      # Extract HTTP code from output
      local http_code="000"
      if [[ "$curl_output" =~ HTTPCODE:([0-9]+) ]]; then
        http_code="${BASH_REMATCH[1]}"
      fi
      
      # For XHTTP, any valid HTTP response code indicates working fronting
      # Valid codes: 200, 400, 401, 403, 404, 405, 500, etc.
      # These all prove the server is reachable and responding through the fronting path
      
      if [[ "$http_code" =~ ^[1-5][0-9][0-9]$ ]]; then
        # Got a valid HTTP response code (1xx, 2xx, 3xx, 4xx, 5xx)
        echo "$ip" >> "$OUTFILE"
        log info "${GREEN}✔︎ $ip ${GRAY}(XHTTP fronting works, HTTP $http_code)"
      else
        # Connection failed - no valid HTTP response
        log info "${RED}✘ $ip ${GRAY}(TLS OK, but XHTTP connection failed - code: $http_code)"
      fi
    fi
  else
    log info "${RED}✘ $ip ${GRAY}(TLS handshake failed)"
  fi
}

export -f probe_one log level_val                      # functions only
export LOGLEVEL DECOY_FULL_URL DECOY_HOST DECOY_PATH DECOY_PORT OUTFILE NONE RED GREEN YELLOW CYAN GRAY PROTOCOL_TYPE  # Export new variables

# Use PARALLEL_JOBS instead of CORES for better performance on network I/O
xargs -n1 -P "$PARALLEL_JOBS" -I{} bash -c 'probe_one "$@"' _ {} < "$SCAN.ips"

GOOD=$(wc -l <"$OUTFILE")
log info "${GREEN}✅ Stage 1 complete! Found ${YELLOW}$GOOD${GREEN} frontable IPs"

######################## 9 · Stage 2: Clean IP Testing with Xray #############
if [[ $GOOD -gt 0 && "$TESTING_MODE" == "stage1+2" ]]; then
  log info "${CYAN}🧪 Starting Stage 2: Testing IPs with Xray config..."
  
  # Create temporary files for Stage 2
  CLEAN_IPS="$WORKDIR/clean.ips"
  
  : > "$CLEAN_IPS"
  
  # Parse Xray config and create a template
  parse_xray_config() {
    local config_url="$1"
    local ip="$2"
    local proxy_port="$3"
    local config_file="$4"
    
    # Extract protocol
    local protocol=$(echo "$config_url" | sed -E 's|^([^:]+)://.*|\1|')
    
    case "$protocol" in
      vless)
        # Parse vless config
        local uuid=$(echo "$config_url" | sed -E 's|^vless://([^@]+)@.*|\1|')
        local address=$(echo "$config_url" | sed -E 's|^vless://[^@]+@([^:/]+).*|\1|')
        local port=$(echo "$config_url" | sed -E 's|^vless://[^@]+@[^:/]+:([0-9]+).*|\1|')
        
        # Extract query parameters
        local query_part=$(echo "$config_url" | sed -E 's|^[^?]*\?(.*)|\1|')
        
        # Parse individual parameters
        local encryption=$(echo "$query_part" | grep -oE 'encryption=([^&]*)' | cut -d= -f2 || echo "none")
        local security=$(echo "$query_part" | grep -oE 'security=([^&]*)' | cut -d= -f2 || echo "tls")
        local sni=$(echo "$query_part" | grep -oE 'sni=([^&]*)' | cut -d= -f2 || echo "$address")
        local alpn=$(echo "$query_part" | grep -oE 'alpn=([^&]*)' | cut -d= -f2 | sed 's/%2C/,/g' || echo "")
        local fp=$(echo "$query_part" | grep -oE 'fp=([^&]*)' | cut -d= -f2 || echo "")
        local type=$(echo "$query_part" | grep -oE 'type=([^&]*)' | cut -d= -f2 || echo "tcp")
        local host=$(echo "$query_part" | grep -oE 'host=([^&]*)' | cut -d= -f2 || echo "$address")
        local path=$(echo "$query_part" | grep -oE 'path=([^&]*)' | cut -d= -f2 | sed 's/%2F/\//g' || echo "/")
        
        # Create VLESS config JSON
        cat > "$config_file" << EOF
{
  "inbounds": [
    {
      "port": $proxy_port,
      "protocol": "socks",
      "settings": {
        "udp": false
      }
    }
  ],
  "outbounds": [
    {
      "protocol": "vless",
      "settings": {
        "vnext": [
          {
            "address": "$ip",
            "port": $port,
            "users": [
              {
                "id": "$uuid",
                "encryption": "$encryption"
              }
            ]
          }
        ]
      },
      "streamSettings": {
        "network": "$type",
        "security": "$security",
        "tlsSettings": {
          "serverName": "$sni"
        },
        "wsSettings": {
          "path": "$path",
          "headers": {
            "Host": "$host"
          }
        }
      }
    }
  ]
}
EOF
        ;;
        
      vmess)
        # For vmess, decode base64 and modify the address
        local decoded=$(echo "$config_url" | sed 's|^vmess://||' | base64 -d 2>/dev/null)
        if [[ -n "$decoded" ]]; then
          # Create a complete config with inbound and update address in the outbound
          cat > "$config_file" << EOF
{
  "inbounds": [
    {
      "port": $proxy_port,
      "protocol": "socks",
      "settings": {
        "udp": false
      }
    }
  ],
  "outbounds": [
    $(echo "$decoded" | jq --arg ip "$ip" '.add = $ip')
  ]
}
EOF
        else
          log error "Failed to decode vmess config"
          return 1
        fi
        ;;
        
      trojan)
        # Parse trojan config
        local password=$(echo "$config_url" | sed -E 's|^trojan://([^@]+)@.*|\1|')
        local address=$(echo "$config_url" | sed -E 's|^trojan://[^@]+@([^:/]+).*|\1|')
        local port=$(echo "$config_url" | sed -E 's|^trojan://[^@]+@[^:/]+:([0-9]+).*|\1|')
        
        # Extract query parameters
        local query_part=$(echo "$config_url" | sed -E 's|^[^?]*\?(.*)|\1|')
        local security=$(echo "$query_part" | grep -oE 'security=([^&]*)' | cut -d= -f2 || echo "tls")
        local sni=$(echo "$query_part" | grep -oE 'sni=([^&]*)' | cut -d= -f2 || echo "$address")
        local type=$(echo "$query_part" | grep -oE 'type=([^&]*)' | cut -d= -f2 || echo "tcp")
        local host=$(echo "$query_part" | grep -oE 'host=([^&]*)' | cut -d= -f2 || echo "$address")
        local path=$(echo "$query_part" | grep -oE 'path=([^&]*)' | cut -d= -f2 | sed 's/%2F/\//g' || echo "/")
        
        # Create Trojan config JSON
        cat > "$config_file" << EOF
{
  "inbounds": [
    {
      "port": $proxy_port,
      "protocol": "socks",
      "settings": {
        "udp": false
      }
    }
  ],
  "outbounds": [
    {
      "protocol": "trojan",
      "settings": {
        "servers": [
          {
            "address": "$ip",
            "port": $port,
            "password": "$password"
          }
        ]
      },
      "streamSettings": {
        "network": "$type",
        "security": "$security",
        "tlsSettings": {
          "serverName": "$sni"
        },
        "wsSettings": {
          "path": "$path",
          "headers": {
            "Host": "$host"
          }
        }
      }
    }
  ]
}
EOF
        ;;
        
      *)
        log error "Unsupported protocol: $protocol"
        return 1
        ;;
    esac
    
    return 0
  }
  
  # Test individual IP with Xray
  test_clean_ip() {
    local ip=$1
    
    # Use a random port to avoid conflicts in parallel testing
    local proxy_port=$((10000 + RANDOM % 50000))
    local xray_config_file="$WORKDIR/xray_config_${ip//\./_}_${proxy_port}.json"
    
    # Parse config for this IP with dynamic port
    if ! parse_xray_config "$XRAY_CONFIG" "$ip" "$proxy_port" "$xray_config_file"; then
      log info "${RED}✘ $ip ${GRAY}(Config parsing failed)"
      return 1
    fi
    
    # Test with Xray using the generated config
    xray run -c "$xray_config_file" >/dev/null 2>&1 &
    local xray_pid=$!
    
    # Give Xray a moment to start
    sleep 3
    
    # Test connection through proxy
    local http_code=$(timeout 8 curl -s -o /dev/null -w "%{http_code}" \
                     --proxy "socks5://127.0.0.1:${proxy_port}" \
                     --connect-timeout 5 \
                     --max-time 8 \
                     "https://www.google.com/generate_204" 2>/dev/null || echo "000")
    
    # Kill Xray process and cleanup
    kill $xray_pid 2>/dev/null || true
    wait $xray_pid 2>/dev/null || true
    rm -f "$xray_config_file"
    
    if [[ "$http_code" == "204" ]]; then
      echo "$ip" >> "$CLEAN_IPS"
      log info "${GREEN}✔︎ $ip ${GRAY}(Clean IP - HTTP 204)"
      return 0
    else
      log info "${RED}✘ $ip ${GRAY}(Not clean - HTTP $http_code)"
      return 1
    fi
  }
  
  export -f test_clean_ip parse_xray_config log level_val
  export XRAY_CONFIG CLEAN_IPS WORKDIR NONE RED GREEN YELLOW CYAN GRAY
  
  # Test frontable IPs in parallel for Stage 2
  log info "${CYAN}Testing ${YELLOW}$GOOD${CYAN} IPs with Xray config ${GRAY}(${YELLOW}$((PARALLEL_JOBS/2))${GRAY} parallel jobs)${CYAN}..."
  
  # Use fewer parallel jobs for Xray testing to avoid overwhelming the system
  xargs -n1 -P "$((PARALLEL_JOBS/2))" -I{} bash -c 'test_clean_ip "$@"' _ {} < "$OUTFILE"
  
  CLEAN_COUNT=$(wc -l <"$CLEAN_IPS")
  
  if [[ $CLEAN_COUNT -gt 0 ]]; then
    # Replace Stage 1 results with Stage 2 clean IPs
    cp "$CLEAN_IPS" "$OUTFILE"
    log info "${GREEN}✅ Stage 2 complete! Found ${YELLOW}$CLEAN_COUNT${GREEN} clean IPs"
    log info "${CYAN}📁 Clean IPs saved: ${GREEN}$OUTFILE"
  else
    log warn "${YELLOW}⚠️  No clean IPs found in Stage 2 testing"
    log info "${CYAN}📁 Original frontable IPs preserved: ${GREEN}$OUTFILE"
  fi
elif [[ $GOOD -gt 0 && "$TESTING_MODE" == "stage1" ]]; then
  log info "${GREEN}✅ Stage 1 complete! Frontable IPs saved without further testing."
elif [[ $GOOD -eq 0 ]]; then
  log warn "${YELLOW}⚠️  No frontable IPs found in Stage 1"
else
  log warn "${YELLOW}⚠️  No frontable IPs found in Stage 1, skipping Stage 2"
fi

FINAL_COUNT=$(wc -l <"$OUTFILE")
log info "${GREEN}🎉 Final Results: ${YELLOW}$FINAL_COUNT${GREEN} working IPs"
log info "${CYAN}📁 Results saved: ${GREEN}$OUTFILE"
log debug "📜 Full log: $LOGFILE"
rm -rf "$WORKDIR"
exit 0 