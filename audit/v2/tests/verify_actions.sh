#!/usr/bin/env sh
# Resolve every commit-pinned action in .github/workflows/*.yml to its upstream tag(s).
# Usage (Git Bash, from the repository root): sh audit/v2/tests/verify_actions.sh
grep -hoE 'uses: *[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}' .github/workflows/*.yml | sed 's/uses: *//' | sort -u |
while IFS=@ read -r repo sha; do
    tags=$(git ls-remote --tags "https://github.com/$repo" 2>/dev/null | grep "^$sha" | awk '{print $2}' | tr '\n' ' ')
    printf '%s %s -> %s\n' "$repo" "$sha" "${tags:-NO MATCHING TAG}"
done
