# SilentWire — Product Definition

## 1. Product Vision

SilentWire is a lightweight, open-source desktop application that helps Ubuntu users understand and monitor their computer's network activity.

## 2. Problem Statement

Users have limited visibility into which applications communicate with external systems and whether those connections represent potential security risks.

## 3. Target Audience

- Ubuntu desktop users
- Software developers
- Security-conscious computer users

## 4. Product Objectives

- Provide visibility into active network connections.
- Identify applications responsible for network activity.
- Highlight potentially suspicious behavior.
- Explain why an activity was flagged.
- Provide a simple and understandable desktop interface.

## 5. Product Principles

- Local-first processing.
- Privacy by design.
- Minimal resource consumption.
- Least privilege.
- Visibility before intervention.
- No mandatory external services.

## 6. MVP Scope

- Active network connection monitoring.
- Process identification.
- Remote IP address and port display.
- Automatic connection refresh.
- Connection filtering.
- Basic suspicious activity detection.

## 7. Out of Scope for MVP

- Automatic traffic blocking.
- Router monitoring.
- Deep packet inspection.
- Machine learning.
- Cloud services.
- Windows and macOS support.
- Reverse DNS lookups, GeoIP, and threat-intelligence lists (no network access in the MVP).
- Background mode, tray icon, desktop notifications, and autostart (postponed until basic monitoring works).
- Monitoring of other network namespaces (e.g. Docker containers).
- Persistence of connection history. *(Draft, M10: local history of findings and a
  baseline of network activity, FR-006, would move into scope; full connection
  history stays out.)*

## 8. Success Criteria

The application can be installed and used on Ubuntu to identify active network connections and explain potentially suspicious activity without requiring the desktop interface to run as root.