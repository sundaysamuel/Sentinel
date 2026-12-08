# Hosting Cyber Suite at a public URL

Cyber Suite is a long-running PowerShell server with files on disk, so it cannot run on Vercel or Netlify
(they only run short functions). It runs on any host that can run a Docker container.

## Render (simplest)
1. Put the project in your GitHub repository (`https://github.com/sundaysamuel/Cyber-Suite`): `git add -A && git commit -m "Cyber Suite" && git push`.
2. On render.com: **New > Blueprint**, choose the repository. It reads `render.yaml`.
3. When it finishes, open **Environment** and copy the generated `CYBERSUITE_SETUP_TOKEN`.
4. Open your `https://<name>.onrender.com` address, enter a username, a password and the setup code. That account is the Super Administrator.
5. Share the URL. Create each tester's account under Administer > Users.

Render sets the host name, HTTPS cookies and proxy trust automatically. The persistent disk (paid starter plan) keeps accounts, cases and the audit log across restarts. On a free plan the data is wiped when the service restarts.

## Railway / Fly.io
Both build the `Dockerfile` as is. Set `CYBERSUITE_SETUP_TOKEN` to a long random value, and mount a volume at `/var/lib/cybersuite`. The public host name is detected from `RAILWAY_PUBLIC_DOMAIN` / `FLY_APP_NAME`; for a custom domain set `CYBERSUITE_ALLOWED_HOSTS` to it.

## Good to know
- The live port check sends packets from the server's cloud network, so it tests what the internet sees, not your office network. Authorised public targets only.
- Anyone with the URL can reach the login page. Keep the setup code private and use strong passwords; turn on two-factor sign-in for administrators.
- Self-hosting with HTTPS in front: see `docs/DEPLOYMENT.md`.
