# AWS Security Group Visualizer

A stateless, offline-first single-page application for visualizing AWS Security Group ingress rules.

## Overview

This tool visualizes **explicit, declarative L3/L4 connectivity** as defined by AWS Security Group ingress rules. It does **not** perform security analysis or reachability analysis.

## Features

- **Offline-first**: Works entirely in the browser with uploaded JSON files
- **Stateless**: No database, no persistence, all processing in memory
- **Declarative only**: Visualizes only what is explicitly stated in Security Group rules
- **Traceable**: Click on edges to see the exact AWS rules that created them
- **Honest degradation**: Clearly shows which required inputs are missing

## Usage

1. Open `index.html` in a modern web browser
2. Upload AWS API JSON responses for the required endpoints:
   - `ec2:DescribeSecurityGroups` (required)
   - `ec2:DescribeNetworkInterfaces` (required)
   - `ec2:DescribeInstances` (required)
   - `ec2:DescribePrefixLists` (required)
   - `ec2:DescribeVpcs` (required)
3. Click "Visualize" to generate the network graph

## Getting AWS API Data

Use AWS CLI to export the required data:

```bash
# Security Groups
aws ec2 describe-security-groups > security-groups.json

# Network Interfaces
aws ec2 describe-network-interfaces > network-interfaces.json

# Instances
aws ec2 describe-instances > instances.json

# Prefix Lists
aws ec2 describe-prefix-lists > prefix-lists.json

# VPCs
aws ec2 describe-vpcs > vpcs.json
```

**Note**: All pagination must be resolved. The AWS CLI handles this automatically when using the commands above.

## What Is Visualized

- **Ingress rules only** (egress rules are ignored)
- Edges represent: `source → destination security group`
- Sources can be:
  - CIDRs (shown as orange ellipses)
  - Other Security Groups (shown as blue boxes)
  - Prefix Lists (shown as green diamonds)

## What Is NOT Visualized

- Egress rules
- Stateful return traffic
- Routing tables, NACLs, IGWs
- Reachability analysis
- Transitive or implied access

## Architecture

- Pure client-side SPA (no server required)
- All processing in memory
- Uses [vis-network](https://visjs.github.io/vis-network/) for graph visualization
- Deterministic rendering based on input data

## Browser Compatibility

Works in modern browsers that support:
- ES6 JavaScript
- File API
- Fetch API (or FileReader API)

Tested in Chrome, Firefox, Safari, and Edge.

