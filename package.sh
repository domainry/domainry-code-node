#!/usr/bin/env sh
set -eu

binary=${1:?usage: package.sh <binary> <linux|macos|windows> <x86_64|aarch64> [output-directory]}
target=${2:?usage: package.sh <binary> <linux|macos|windows> <x86_64|aarch64> [output-directory]}
architecture=${3:?usage: package.sh <binary> <linux|macos|windows> <x86_64|aarch64> [output-directory]}
output_directory=${4:-dist}

case "$target" in linux|macos|windows) ;; *) echo "unsupported target: $target" >&2; exit 1 ;; esac
case "$architecture" in x86_64|aarch64) ;; *) echo "unsupported architecture: $architecture" >&2; exit 1 ;; esac
test -f "$binary"

root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
version=$(awk -F '"' '/^version = / { print $2; exit }' "$root/Cargo.toml")
package_name=domainry-code-node-$version-$target-$architecture
temporary=$(mktemp -d)
trap 'rm -rf "$temporary"' EXIT

mkdir -p "$temporary/$package_name/bin" "$output_directory"
if [ "$target" = windows ]; then
  cp "$binary" "$temporary/$package_name/bin/domainry-code-node.exe"
  cp "$root/deploy/install.ps1" "$temporary/$package_name/install.ps1"
else
  cp "$binary" "$temporary/$package_name/bin/domainry-code-node"
  chmod 0755 "$temporary/$package_name/bin/domainry-code-node"
  cp "$root/deploy/install.sh" "$temporary/$package_name/install.sh"
  chmod 0755 "$temporary/$package_name/install.sh"
fi
cp "$root/README.md" "$temporary/$package_name/README.md"

tar -czf "$output_directory/$package_name.tar.gz" -C "$temporary" "$package_name"
echo "Node package created: $output_directory/$package_name.tar.gz"
