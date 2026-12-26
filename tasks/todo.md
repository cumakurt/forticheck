# Remaining FortiGate coverage and portal parity

## Plan
- [x] Normalize identity, UTM, nested zone members, HA mode, SSL-VPN split tunnel, and administrator status
- [x] Add remaining static checks: identity/UTM, profile content, LDAP/RADIUS, API users, SSL-VPN portals, HA hardening, automation, proxy, wireless, certificates
- [x] Add remaining FortiOS tables: TACACS+, FSSO, SAML, application/DLP/WAF, multicast, central SNAT, BGP/OSPF, WAN DHCP/DNS, fabric, GRE, IKEv1
- [x] Keep CLI and portal archives on HTML, JSON, and PDF, and reuse original assessment inputs on rerun
- [x] Record portal management history and discover accepted-risk files beside the portal database
- [x] Show the new inventories and missing charts in the portal inspection view
- [x] Add tests, rebuild the portal, and verify CLI plus browser flows

## Verification
- [x] pytest
- [x] coverage fixture findings
- [x] portal coverage section and charts
- [x] CLI diff publishes HTML, JSON, and PDF

## Review
Identity, UTM, and remaining FortiOS tables are scored in CLI, HTML/PDF, and the portal Coverage view. Offline backups still cannot provide live sessions, traffic logs, FortiGuard reputation, or running HA state.
