# ARMS Platform — COM7014 Advanced Computing Project

## Continuous Security Assurance and Incident Readiness Platform

### Quick Start

1. Install Docker Desktop and ensure it's running
2. Clone/copy this project folder
3. Start the web tier:
   ```bash
   cd arms-platform
   docker compose up -d --build
   ```
4. Wait ~30 seconds for MySQL to initialise
5. Test: `curl http://localhost:8080/`

### Architecture

```
Internet/Host → [nginx :8080] → [Flask webapp :5000] → [MySQL :3306]
                   (DMZ)              (DMZ+Backend)       (Backend only)
```

- **arms-dmz** network: nginx + webapp (externally reachable)
- **arms-backend** network: webapp + db (internal only, no external access)

### Components

| Component | Container | Port | Network |
|-----------|-----------|------|---------|
| Reverse Proxy | arms-proxy | 8080 (published) | dmz |
| Web Application | arms-webapp | 5000 (internal) | dmz + backend |
| Database | arms-db | 3306 (internal) | backend |
| Windows Endpoint | VirtualBox VM | N/A | Host-only adapter |

### Log Locations

| Source | Path |
|--------|------|
| Nginx access log | `logs/web/access.log` |
| Nginx error log | `logs/web/error.log` |
| Flask app log | `logs/web/app.log` |
| Sysmon events | `logs/endpoint/sysmon_events.json` |
| Security events | `logs/endpoint/security_events.json` |
| System events | `logs/endpoint/system_events.json` |
| PowerShell events | `logs/endpoint/powershell_events.json` |

### Test Accounts

| Username | Password | Role |
|----------|----------|------|
| admin | admin123 | admin |
| jsmith | password1 | user |
| mwilson | password2 | user |
| analyst | analyst99 | analyst |

### Baseline vs Hardened Configuration

The lab starts in **baseline** (weak) configuration:
- No HTTP security headers
- Admin panel accessible without authentication
- Server version exposed

To switch to **hardened** configuration:
1. Uncomment security headers in `docker/nginx/nginx.conf`
2. Uncomment auth checks in `docker/webapp/app.py` (lines marked HARDENED)
3. Rebuild: `docker compose up -d --build`

### Endpoint Log Export

On the Windows VM, run:
```powershell
powershell -ExecutionPolicy Bypass -File export-logs.ps1
```

### Stopping the Lab

```bash
docker compose down        # Stop containers
docker compose down -v     # Stop and remove database volume (full reset)
```
