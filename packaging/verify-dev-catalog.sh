#!/bin/bash
# Release gate before switching Dev to a SafeAgent version: validate the PUBLISHED catalog with the
# Assessment API's own schema. A rejected catalog makes every installer download fail (HTTP 500),
# as on 28 Nov 2026. Usage: NUCLEUS_APPS_DIR=/path/to/nucleus-apps verify-dev-catalog.sh 0.3.0 <40-char sha>
set -euo pipefail
version=${1:?version}; source=${2:?source sha}
[[ "$version" =~ ^0\.[23]\.[0-9]+$ && "$source" =~ ^[0-9a-f]{40}$ ]] || { echo 'Invalid version or source SHA' >&2; exit 2; }
policy="${NUCLEUS_APPS_DIR:?set NUCLEUS_APPS_DIR}/apps/assessment/src/modules/v2/safeagent/distribution.policy.js"
[[ -f "$policy" ]] || { echo "Server schema not found: $policy" >&2; exit 2; }
catalog=$(gcloud storage cat "gs://safeagent_org/internal-dev/$version/$source/catalog.json")
cd "$(dirname "$policy")/../../../.."
printf '%s' "$catalog" | ASSESSMENT_V2_SAFEAGENT_VERSION="$version" ASSESSMENT_V2_SAFEAGENT_SOURCE_COMMIT="$source" \
  node -e "const p=require('$policy');try{p.catalog(JSON.parse(require('fs').readFileSync(0,'utf8')));console.log('VALID: Dev may be switched to $version')}catch(e){console.error('INVALID: do NOT switch Dev:',e.message);process.exit(1)}"
