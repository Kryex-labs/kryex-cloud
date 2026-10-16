# Oracle Free Tier Deploy

This backend is a normal FastAPI app, so the simplest Oracle setup is a small Ubuntu VM on Oracle Cloud Free Tier.

## What you need

- Oracle Cloud Free Tier account
- Ubuntu VM
- Python 3.11+ and `pip`
- Your existing Supabase and database credentials
- The license signing key pair (the same one production uses, from your secure store — it is not in git)

## Install

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git

git clone https://github.com/Kryex-labs/kryex-cloud.git
cd kryex-cloud

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Configure

Create `.env` in the repo root with at least:

```env
SUPABASE_URL=...
SUPABASE_ANON_KEY=...
DATABASE_URL=postgresql://...
ADMIN_TOKEN=...
JWT_PRIVATE_KEY_PATH=keys/jwt_private.pem
JWT_PUBLIC_KEY_PATH=keys/jwt_public.pem
```

Copy the signing key pair onto the VM yourself (it is not in the repository), or set `JWT_PRIVATE_KEY_PEM` / `JWT_PUBLIC_KEY_PEM` with the PEM contents instead of the paths. The server refuses to start without them.

## Run

```bash
source .venv/bin/activate
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

## Production note

For a real deployment, put `uvicorn` behind `systemd` and a reverse proxy like Nginx, or use an Oracle load balancer later if needed.
