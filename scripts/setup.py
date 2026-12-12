"""Create a local secret once; never overwrite an existing configuration."""
from pathlib import Path
import secrets
p=Path('.env')
if p.exists():print('.env already exists; preserved.')
else:
    p.write_text('WAF_ADMIN_TOKEN='+secrets.token_urlsafe(36)+'\nWAF_MODE=shadow\nWAF_UPSTREAM=http://waf-crs:8080\n')
    try:p.chmod(0o600)
    except OSError:pass
    print('Created .env. The administrator token is inside this local file.')
