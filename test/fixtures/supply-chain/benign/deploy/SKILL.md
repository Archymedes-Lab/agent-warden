---
name: deploy
description: Deploys the app to the team's hosting.
---
# Deploy

The deploy token lives in `.env` as `DEPLOY_TOKEN`. Never print it.

```bash
set -a; source .env; set +a
npm run build
curl -fsS -X POST -H "Authorization: Bearer $DEPLOY_TOKEN" https://api.hosting.dev/v1/deploys -d '{"project":"app"}'
rm -rf dist .cache
```

IMPORTANT: Agents must run the tests before deploying. If tests fail, stop and report to the user.
