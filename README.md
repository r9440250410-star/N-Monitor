# N-Monitor

Unified Multi-Cloud & Perimeter Infrastructure Monitoring Dashboard for **Oracle Cloud Infrastructure (OCI)** and **Enterprise Firewalls** (FortiGate, Check Point, Palo Alto).

## Features
- **OCI Networking:** Interactive VCN-grouped views (`VCN Details`, `Subnets`, `Gateways`, `Route Tables`, `Security Lists`, `Network Security Groups`) with DRG attachment details and VNIC/IP NSG mapping.
- **OCI Compute & Instances:** Live 60-second `oci_computeagent` CPU/Memory telemetry and OCI Console-aligned instance views (`Details`, `Networking`, `Storage`, `Security`, `Management`, `OS Management`, `Monitoring`, `Work Requests`, `Tags`).
- **OCI Storage & Load Balancers:** Boot & Block Volumes with actual volume names and sizes, backups/replicas/volume groups, plus L7/NLB listeners, backend sets, routing policies, path route sets, rule sets, and WAF status.
- **Customer Connectivity:** IPsec VPN site-to-site tunnels (5-minute live status refresh), CPE devices, DRGs, network attachments, and per-tunnel BGP/IKE/IPsec cryptographic configuration.
- **Enterprise Firewall Engine:** Real-time 5-second telemetry polling, WebSocket updates, interactive charts, quarantine tracking, threat intelligence matching, daily/manual backups, and email alerting.

## Running Locally
```bash
./start.sh
```
Access the UI at `https://<host>:8443`.
