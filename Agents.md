# Agents.md

## Purpose

This project provides a **stateless visualiser for AWS Security Groups**, intended to help humans understand **explicit, declarative L3/L4 connectivity** as defined by AWS Security Group ingress rules.

It is **not** a security analysis engine.

---

## Core Principles

- **Declarative only**  
  Visualise *only* what is explicitly stated in Security Group ingress rules.  
  - No transitive reachability  
  - No inferred access  
  - No application-level assumptions  
  - No stateful reverse traffic  

- **Stateless by design**  
  - No database  
  - No persistence  
  - No derived data formats  
  - Raw AWS API JSON in → visualisation out  

- **Offline-first**  
  - Primary use case: user-supplied AWS API JSON files  
  - Cloud-based account access is optional and secondary  

- **Honest degradation**  
  - Missing inputs are surfaced clearly  
  - No silent inference or guesswork  

---

## Inputs

The application consumes **raw AWS API JSON outputs**, exactly as produced by:
- aws-cli
- AWS SDKs
- a future cloud backend

There is:
- no intermediate schema
- no bundle format
- no pattern matching

Users explicitly assign each file to a specific API slot.

### Required API inputs

- `ec2:DescribeSecurityGroups`
- `ec2:DescribeNetworkInterfaces`
- `ec2:DescribeInstances`
- `ec2:DescribePrefixLists`
- `ec2:DescribeVpcs`

### Optional (context only)

- `elbv2:DescribeLoadBalancers`
- `elbv2:DescribeListeners`
- EKS metadata APIs

All pagination **must already be resolved** in the provided JSON (aws-cli does this by default).

---

## What Is Visualised

- **Ingress rules only**
- Edges exist *iff* a rule exists:

  ```
  source → destination security group
  ```

- Sources may be:
  - CIDRs
  - other Security Groups
  - Prefix Lists

Edges are traceable back to exact AWS rules.

---

## What Is Explicitly Out of Scope

- Egress rules
- Stateful return traffic
- Routing tables, NACLs, IGWs
- Reachability analysis (“can X reach Y?”)
- Transitive or implied access
- Continuous monitoring or drift detection

---

## Architecture

- **Client-side SPA** is sufficient and preferred
- All processing is in memory
- Joins are strict and mechanical (key-based only)
- Rendering is deterministic

### Live AWS mode (future)

If offered as a cloud service:
- Backend only fetches AWS API data
- Emits the same raw JSON objects
- Uses the same rendering pipeline
- Frontend never handles AWS credentials

---

## Design Goal

Produce diagrams that are:
- correct under AWS Security Group semantics
- auditable
- readable in complex (EKS-heavy) environments
- explicit about what they do *not* claim

If a diagram answers *“can this reach that?”*, the design has failed.

---

## Non-Goals

- Being exhaustive
- Being “smart”
- Replacing AWS Reachability Analyzer
- Providing security guarantees

Clarity and correctness take priority over completeness.
