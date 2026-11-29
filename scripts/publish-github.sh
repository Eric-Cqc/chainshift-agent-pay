#!/usr/bin/env bash
set -euo pipefail
REPO_NAME="${1:-chainshift-agent-pay}"
cd "$(dirname "$0")/.."
if [ ! -d .git ]; then
  git init -b main
  git add -A
  git commit -m "feat: ChainShift Agent Pay + Path-B 9/9 sealed evidence + Alipay RSA2 SDK v4.14.0 + refund entitlements"
fi
gh repo create "Eric-Cqc/$REPO_NAME" --public --source=. --remote=origin --push \
  --description "Supply-chain evidence-gated payable controller with bounded Alipay Agent Pay, Path-B immutable sealing (9/9), and RSA2 sandbox verification"
gh repo edit "Eric-Cqc/$REPO_NAME" --add-topic alipay --add-topic agent-pay --add-topic payathon --add-topic supply-chain
echo "Published: https://github.com/Eric-Cqc/$REPO_NAME"
