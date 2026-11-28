#!/usr/bin/env bash
set -euo pipefail

APP_NAME="${APP_NAME:-zerotrust-to-wireguard}"
RELEASE_TAG="${RELEASE_TAG:?RELEASE_TAG must be set (e.g. v0.1.1)}"

if [[ ! "$RELEASE_TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "Error: tag '$RELEASE_TAG' must match semver format vMAJOR.MINOR.PATCH[-prerelease]" >&2
  exit 1
fi

if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
  SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"
fi

rm -rf dist stage
mkdir -p dist

targets=(
  "linux amd64"
  "linux arm64"
  "darwin amd64"
  "darwin arm64"
  "windows amd64"
  "windows arm64"
)

for target in "${targets[@]}"; do
  read -r goos goarch <<< "$target"
  bin="$APP_NAME"
  if [[ "$goos" == "windows" ]]; then
    bin="${APP_NAME}.exe"
  fi

  archive_base="${APP_NAME}_${RELEASE_TAG}_${goos}_${goarch}"
  stage_dir="stage/${archive_base}"
  mkdir -p "$stage_dir"

  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
    go build -trimpath \
    -ldflags="-s -w -X main.version=${RELEASE_TAG}" \
    -o "${stage_dir}/${bin}" \
    ./cmd/zerotrust-to-wireguard

  cp README.md LICENSE "$stage_dir/"
  chmod a-s,a-t,u=rwx,go=rx "$stage_dir" "${stage_dir}/${bin}"
  chmod a-s,a-t,u=rw,go=r "${stage_dir}/README.md" "${stage_dir}/LICENSE"

  # Normalize mtimes for reproducible archives across tar.gz and zip
  touch -d "@${SOURCE_DATE_EPOCH}" \
    "${stage_dir}/${bin}" \
    "${stage_dir}/README.md" \
    "${stage_dir}/LICENSE" \
    "$stage_dir"

  if [[ "$goos" == "windows" ]]; then
    (
      cd stage
      zip -X -q "../dist/${archive_base}.zip" \
        "${archive_base}/" \
        "${archive_base}/LICENSE" \
        "${archive_base}/README.md" \
        "${archive_base}/${bin}"
    )
  else
    tar -C stage \
      --sort=name \
      --mtime="@${SOURCE_DATE_EPOCH}" \
      --owner=0 \
      --group=0 \
      --numeric-owner \
      --no-acls \
      --no-xattrs \
      --no-selinux \
      -cf - \
      "$archive_base" | gzip -9 -n > "dist/${archive_base}.tar.gz"
  fi
done

# Strictly verify tarballs: exact 4 entries, 0/0 ownership, exact mode bits (no ./, no special bits),
# and confirm extracting with -p (root's default --same-permissions) never alters a 0700 target directory.
tar_count=0
smoke_tested=0
for archive in dist/*.tar.gz; do
  tar_count=$((tar_count + 1))
  base="${archive#dist/}"
  expected_dir="${base%.tar.gz}"

  tar --numeric-owner -tvzf "$archive" | awk -v archive="$archive" -v dir="$expected_dir" -v app="$APP_NAME" '
    {
      if (NF != 6) {
        printf("Error: %s unexpected entry format: %s\n", archive, $0) > "/dev/stderr"
        failed = 1; exit 1
      }
      mode = $1; owner = $2; path = $6
      if (owner != "0/0") {
        printf("Error: %s non-0/0 owner %s: %s\n", archive, owner, $0) > "/dev/stderr"
        failed = 1; exit 1
      }
      if (path == dir "/") {
        if (mode != "drwxr-xr-x") { printf("Error: %s bad dir mode %s: %s\n", archive, mode, $0) > "/dev/stderr"; failed = 1; exit 1 }
      } else if (path == dir "/" app) {
        if (mode != "-rwxr-xr-x") { printf("Error: %s bad bin mode %s: %s\n", archive, mode, $0) > "/dev/stderr"; failed = 1; exit 1 }
      } else if (path == dir "/README.md" || path == dir "/LICENSE") {
        if (mode != "-rw-r--r--") { printf("Error: %s bad doc mode %s: %s\n", archive, mode, $0) > "/dev/stderr"; failed = 1; exit 1 }
      } else {
        printf("Error: %s unexpected path: %s\n", archive, $0) > "/dev/stderr"
        failed = 1; exit 1
      }
      seen[path]++
      total++
    }
    END {
      if (failed) exit 1
      if (total != 4 || seen[dir "/"] != 1 || seen[dir "/" app] != 1 || seen[dir "/README.md"] != 1 || seen[dir "/LICENSE"] != 1) {
        printf("Error: %s archive entries incomplete (total=%d)\n", archive, total) > "/dev/stderr"
        exit 1
      }
    }
  '

  for extra_flag in "" "--strip-components=1"; do
    probe_dir="$(mktemp -d)"
    chmod 0700 "$probe_dir"
    if [[ -n "$extra_flag" ]]; then
      tar -pxzf "$archive" -C "$probe_dir" "$extra_flag"
    else
      tar -pxzf "$archive" -C "$probe_dir"
    fi
    probe_mode="$(stat -c '%a' "$probe_dir")"
    if [[ "$probe_mode" != "700" ]]; then
      rm -rf "$probe_dir"
      echo "Error: extracting $archive (flags='$extra_flag') changed 0700 target dir mode to $probe_mode" >&2
      exit 1
    fi

    # Smoke-test the extracted linux/amd64 release binary on the Linux CI runner
    if [[ -z "$extra_flag" && "$expected_dir" == *_linux_amd64 && "$(uname -s)" == "Linux" && "$(uname -m)" == "x86_64" ]]; then
      version_out="$("${probe_dir}/${expected_dir}/${APP_NAME}" --version)"
      if [[ "$version_out" != "${APP_NAME} ${RELEASE_TAG}" ]]; then
        rm -rf "$probe_dir"
        echo "Error: unexpected --version output '$version_out' (expected '${APP_NAME} ${RELEASE_TAG}')" >&2
        exit 1
      fi
      "${probe_dir}/${expected_dir}/${APP_NAME}" --list-profiles >/dev/null
      smoke_tested=1
    fi

    rm -rf "$probe_dir"
  done
done

if [[ "$tar_count" -ne 4 ]]; then
  echo "Error: expected 4 .tar.gz archives, got $tar_count" >&2
  exit 1
fi
if [[ "$(uname -s)" == "Linux" && "$(uname -m)" == "x86_64" && "$smoke_tested" -ne 1 ]]; then
  echo "Error: linux/amd64 smoke test did not execute" >&2
  exit 1
fi

# Verify Windows zip archives contain exact 4 safe entries under top-level directory
zip_count=0
for archive in dist/*.zip; do
  zip_count=$((zip_count + 1))
  base="${archive#dist/}"
  expected_dir="${base%.zip}"
  unzip -Z1 "$archive" | awk -v archive="$archive" -v dir="$expected_dir" -v app="${APP_NAME}.exe" '
    {
      if ($0 != dir "/" && $0 != dir "/" app && $0 != dir "/README.md" && $0 != dir "/LICENSE") {
        printf("Error: %s unexpected zip entry: %s\n", archive, $0) > "/dev/stderr"
        failed = 1; exit 1
      }
      seen[$0]++
      total++
    }
    END {
      if (failed) exit 1
      if (total != 4 || seen[dir "/"] != 1 || seen[dir "/" app] != 1 || seen[dir "/README.md"] != 1 || seen[dir "/LICENSE"] != 1) {
        printf("Error: %s zip entries incomplete (total=%d)\n", archive, total) > "/dev/stderr"
        exit 1
      }
    }
  '
done
if [[ "$zip_count" -ne 2 ]]; then
  echo "Error: expected 2 .zip archives, got $zip_count" >&2
  exit 1
fi

rm -rf stage
(cd dist && LC_ALL=C sha256sum *.tar.gz *.zip > checksums.txt)
cat dist/checksums.txt
