#!/bin/bash
# AWS Security Group Visualizer CLI Wrapper
# Fetches AWS API data and launches the visualizer

set -e  # Exit on error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Get the directory where this script is located
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
INDEX_HTML="${SCRIPT_DIR}/index.html"

# Check if index.html exists
if [ ! -f "$INDEX_HTML" ]; then
    echo -e "${RED}Error: index.html not found at ${INDEX_HTML}${NC}" >&2
    exit 1
fi

# Check if jq is installed
if ! command -v jq &> /dev/null; then
    echo -e "${RED}Error: jq is required but not installed.${NC}" >&2
    exit 1
fi

# Check if aws CLI is installed
if ! command -v aws &> /dev/null; then
    echo -e "${RED}Error: AWS CLI is required but not installed.${NC}" >&2
    exit 1
fi

echo -e "${BLUE}=== AWS Security Group Visualizer ===${NC}"
echo ""

# Function to run AWS command and show progress
# Stores output in a variable passed by reference
run_aws_command() {
    local description=$1
    local command=$2
    local output_var=$3
    local json_output exit_code
    
    echo -e "${YELLOW}→ ${description}...${NC}"
    
    # Capture stdout (JSON output) - stderr will be shown separately if command fails
    # Use command substitution to capture stdout only
    json_output=$(eval "$command" 2>&1)
    exit_code=$?
    
    # If command succeeded, output is the JSON from stdout
    if [ $exit_code -eq 0 ]; then
        # Store the output in the variable passed by name
        # Use printf to safely assign (handles special characters)
        printf -v "$output_var" "%s" "$json_output"
        echo -e "${GREEN}  ✓ ${description} completed${NC}"
        return 0
    else
        echo -e "${RED}  ✗ ${description} failed${NC}" >&2
        # Show error output (which is in json_output when command fails)
        echo "$json_output" >&2
        return 1
    fi
}

# Run all AWS API commands
echo -e "${BLUE}Fetching AWS API data...${NC}"
echo ""

FAILED=0

# Security Groups
run_aws_command "Fetching Security Groups" \
    "aws ec2 describe-security-groups" \
    "SECURITY_GROUPS_JSON" || FAILED=$((FAILED + 1))

# Network Interfaces
run_aws_command "Fetching Network Interfaces" \
    "aws ec2 describe-network-interfaces" \
    "NETWORK_INTERFACES_JSON" || FAILED=$((FAILED + 1))

# Instances
run_aws_command "Fetching Instances" \
    "aws ec2 describe-instances" \
    "INSTANCES_JSON" || FAILED=$((FAILED + 1))

# Prefix Lists
run_aws_command "Fetching Prefix Lists" \
    "aws ec2 describe-prefix-lists" \
    "PREFIX_LISTS_JSON" || FAILED=$((FAILED + 1))

# VPCs
run_aws_command "Fetching VPCs" \
    "aws ec2 describe-vpcs" \
    "VPCS_JSON" || FAILED=$((FAILED + 1))

# Load Balancers (optional - don't fail if this fails)
LOAD_BALANCERS_JSON=""
run_aws_command "Fetching Load Balancers (optional)" \
    "aws elbv2 describe-load-balancers" \
    "LOAD_BALANCERS_JSON" || echo -e "${YELLOW}  ⚠ Load Balancers fetch failed (continuing anyway)${NC}"

echo ""

# Check if we have at least the required data
MISSING_REQUIRED=0

if [ -z "$SECURITY_GROUPS_JSON" ]; then
    echo -e "${RED}Error: Security Groups data is missing${NC}" >&2
    MISSING_REQUIRED=$((MISSING_REQUIRED + 1))
fi

if [ -z "$NETWORK_INTERFACES_JSON" ]; then
    echo -e "${RED}Error: Network Interfaces data is missing${NC}" >&2
    MISSING_REQUIRED=$((MISSING_REQUIRED + 1))
fi

if [ -z "$INSTANCES_JSON" ]; then
    echo -e "${RED}Error: Instances data is missing${NC}" >&2
    MISSING_REQUIRED=$((MISSING_REQUIRED + 1))
fi

if [ -z "$PREFIX_LISTS_JSON" ]; then
    echo -e "${RED}Error: Prefix Lists data is missing${NC}" >&2
    MISSING_REQUIRED=$((MISSING_REQUIRED + 1))
fi

if [ -z "$VPCS_JSON" ]; then
    echo -e "${RED}Error: VPCs data is missing${NC}" >&2
    MISSING_REQUIRED=$((MISSING_REQUIRED + 1))
fi

if [ $MISSING_REQUIRED -gt 0 ]; then
    echo -e "${RED}Error: Missing required API outputs. Cannot proceed.${NC}" >&2
    exit 1
fi

# Combine all JSON into a single array using jq
echo -e "${BLUE}Combining API outputs into array...${NC}"

# Use process substitution to feed JSON from variables to jq
# jq -s combines multiple JSON inputs into an array
if [ -n "$LOAD_BALANCERS_JSON" ]; then
    JSON_ARRAY=$(jq -s '.' \
        <(echo "$SECURITY_GROUPS_JSON") \
        <(echo "$NETWORK_INTERFACES_JSON") \
        <(echo "$INSTANCES_JSON") \
        <(echo "$PREFIX_LISTS_JSON") \
        <(echo "$VPCS_JSON") \
        <(echo "$LOAD_BALANCERS_JSON"))
else
    JSON_ARRAY=$(jq -s '.' \
        <(echo "$SECURITY_GROUPS_JSON") \
        <(echo "$NETWORK_INTERFACES_JSON") \
        <(echo "$INSTANCES_JSON") \
        <(echo "$PREFIX_LISTS_JSON") \
        <(echo "$VPCS_JSON"))
fi

# Validate the JSON array
if ! echo "$JSON_ARRAY" | jq empty 2>/dev/null; then
    echo -e "${RED}Error: Failed to create valid JSON array${NC}" >&2
    exit 1
fi

echo -e "${GREEN}  ✓ JSON array created successfully${NC}"
echo ""

# Create temporary HTML file
# mktemp requires X's at the very end, so create without extension then add it
TMP_HTML_TMP=$(mktemp /tmp/secviz-XXXXXX)
TMP_HTML="${TMP_HTML_TMP}.html"
mv "$TMP_HTML_TMP" "$TMP_HTML"
trap 'rm -f "$TMP_HTML"' EXIT

echo -e "${BLUE}Creating temporary HTML file...${NC}"

# Copy index.html and replace the placeholder
# Minify JSON to a single line for easier replacement
MINIFIED_JSON=$(echo "$JSON_ARRAY" | jq -c .)

# Use awk for replacement (standard POSIX tool, handles special characters reliably)
awk -v json_data="$MINIFIED_JSON" '
    /const CLI_INJECTED_DATA = \[\]/ {
        gsub(/const CLI_INJECTED_DATA = \[\];/, "const CLI_INJECTED_DATA = " json_data ";")
    }
    { print }
' "$INDEX_HTML" > "$TMP_HTML"

# Verify the replacement worked
if grep -q "const CLI_INJECTED_DATA = \[\]" "$TMP_HTML"; then
    echo -e "${RED}  ✗ Error: Failed to replace placeholder${NC}" >&2
    exit 1
fi

echo -e "${GREEN}  ✓ Temporary file created: ${TMP_HTML}${NC}"
echo ""

# Launch the HTML file
echo -e "${BLUE}Launching visualizer...${NC}"

# Detect OS and open accordingly
if [[ "$OSTYPE" == "darwin"* ]]; then
    # macOS - use direct path, not file:// URL (Safari has issues with file:// for temp files)
    open "$TMP_HTML"
elif [[ "$OSTYPE" == "linux-gnu"* ]]; then
    # Linux
    if command -v xdg-open &> /dev/null; then
        xdg-open "file://${TMP_HTML}"
    elif command -v gnome-open &> /dev/null; then
        gnome-open "file://${TMP_HTML}"
    else
        echo -e "${YELLOW}Could not automatically open browser. Please open: file://${TMP_HTML}${NC}"
    fi
else
    echo -e "${YELLOW}Unknown OS. Please open: file://${TMP_HTML}${NC}"
fi

echo ""
echo -e "${GREEN}✓ Visualizer launched!${NC}"

# Sleep to allow browser time to open the file before script exits
sleep 3

