#!/usr/bin/env bash
set -euo pipefail

marker="<!-- release-run:$GITHUB_RUN_ID revision:$REVISION -->"
id=""
if (( GITHUB_RUN_ATTEMPT > 1 )); then
  # The authenticated list also includes drafts whose pending tag is not
  # returned by the REST endpoint for published tags.
  id="$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases?per_page=100" \
    --jq ".[] | select(.tag_name == \"$VERSION\") | .id")"
fi
if [[ -z "$id" ]]; then
  printf '\n%s\n' "$marker" >> release-notes.md
  gh release create "$VERSION" --repo "$GITHUB_REPOSITORY" --draft --verify-tag \
    --title "$VERSION" --notes-file release-notes.md
  id="$(gh release view "$VERSION" --repo "$GITHUB_REPOSITORY" --json databaseId --jq .databaseId)"
fi
[[ "$id" =~ ^[1-9][0-9]*$ ]]
gh api "repos/$GITHUB_REPOSITORY/releases/$id" > draft.json
python3 scripts/ci/release_manifest.py missing --root release-assets --draft draft.json \
  --version "$VERSION" --marker "$marker" --starters starter-ids.txt > missing-assets.txt
while IFS= read -r asset_id; do
  gh api --method DELETE "repos/$GITHUB_REPOSITORY/releases/assets/$asset_id"
done < starter-ids.txt
mapfile -t missing < missing-assets.txt
if (( ${#missing[@]} )); then
  gh release upload "$VERSION" --repo "$GITHUB_REPOSITORY" "${missing[@]}"
fi
echo "release_id=$id" >> "$GITHUB_OUTPUT"
