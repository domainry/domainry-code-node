#!/usr/bin/env sh
set -eu

usage='usage: install.sh <control-url> <guard-endpoint> <guard-token-file> <conversation-context-public-key-file> <console-endpoint> <code-event-credential-file> <secret-endpoint> <secret-token-file> <usage-endpoint> <usage-token-file>'
control_url=${1:?$usage}
guard_endpoint=${2:?$usage}
guard_token_source=${3:?$usage}
conversation_context_public_key_source=${4:?$usage}
console_endpoint=${5:?$usage}
console_endpoint=${console_endpoint%/}
code_event_credential_source=${6:?$usage}
secret_endpoint=${7:?$usage}
secret_token_source=${8:?$usage}
usage_endpoint=${9:?$usage}
usage_token_source=${10:?$usage}
case "$control_url" in
  *[!A-Za-z0-9:/.?=_-]*|'')
    echo "control-url contains unsupported characters" >&2
    exit 1
    ;;
esac
case "$guard_endpoint" in
  http://*|https://*) ;;
  *) echo "guard-endpoint must use http or https" >&2; exit 1 ;;
esac
case "$console_endpoint" in http://*|https://*) ;; *) echo "console-endpoint must use http or https" >&2; exit 1 ;; esac
case "$secret_endpoint" in http://*|https://*) ;; *) echo "secret-endpoint must use http or https" >&2; exit 1 ;; esac
case "$usage_endpoint" in http://*|https://*) ;; *) echo "usage-endpoint must use http or https" >&2; exit 1 ;; esac

package_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
source_binary="$package_dir/bin/domainry-code-node"
install_dir=${HOME:?}/.local/bin
data_dir=$HOME/.domainry-code-node
destination=$install_dir/domainry-code-node
temporary_binary=$install_dir/.domainry-code-node.installing
guard_file=$data_dir/runtime-guard.json
guard_token_file=$data_dir/guard-service-token
conversation_context_public_key_file=$data_dir/conversation-context-public-key
notification_file=$data_dir/runtime-notification.json
code_event_credential_file=$data_dir/code-event-service-credential
secret_token_file=$data_dir/secret-service-token
usage_token_file=$data_dir/usage-service-token

mkdir -p "$install_dir" "$data_dir"
cp "$guard_token_source" "$guard_token_file"
chmod 0600 "$guard_token_file"
cp "$conversation_context_public_key_source" "$conversation_context_public_key_file"
chmod 0600 "$conversation_context_public_key_file"
cp "$code_event_credential_source" "$code_event_credential_file"
chmod 0600 "$code_event_credential_file"
cp "$secret_token_source" "$secret_token_file"
chmod 0600 "$secret_token_file"
cp "$usage_token_source" "$usage_token_file"
chmod 0600 "$usage_token_file"
printf '{\n  "endpoint": "%s",\n  "serviceTokenFile": "%s",\n  "conversationContextPublicKeyFile": "%s"\n}\n' "$guard_endpoint" "$guard_token_file" "$conversation_context_public_key_file" > "$guard_file"
chmod 0600 "$guard_file"
printf '{\n  "identityEndpoint": "%s",\n  "eventEndpoint": "%s/console-code-events/v1/events",\n  "applicationKey": "domainry-runtime",\n  "audience": "domainry-console",\n  "serviceCredentialFile": "%s"\n}\n' "$console_endpoint" "$console_endpoint" "$code_event_credential_file" > "$notification_file"
chmod 0600 "$notification_file"
cp "$source_binary" "$temporary_binary"
chmod 0755 "$temporary_binary"
mv -f "$temporary_binary" "$destination"

case "$(uname -s)" in
  Darwin)
    service_dir=$HOME/Library/LaunchAgents
    service_file=$service_dir/com.domainry.code-node.plist
    mkdir -p "$service_dir"
    cat > "$service_file.tmp" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.domainry.code-node</string>
  <key>ProgramArguments</key><array>
    <string>$destination</string><string>--data-dir</string><string>$data_dir</string>
    <string>--control-url</string><string>$control_url</string>
    <string>--runtime-guard-file</string><string>$guard_file</string>
    <string>--runtime-notification-file</string><string>$notification_file</string>
    <string>--secret-endpoint</string><string>$secret_endpoint</string>
    <string>--secret-token-file</string><string>$secret_token_file</string>
    <string>--usage-endpoint</string><string>$usage_endpoint</string>
    <string>--usage-token-file</string><string>$usage_token_file</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>StandardOutPath</key><string>$data_dir/node.log</string>
  <key>StandardErrorPath</key><string>$data_dir/node.error.log</string>
</dict></plist>
EOF
    mv -f "$service_file.tmp" "$service_file"
    launchctl bootout "gui/$(id -u)/com.domainry.code-node" 2>/dev/null || true
    launchctl bootstrap "gui/$(id -u)" "$service_file"
    ;;
  Linux)
    service_dir=$HOME/.config/systemd/user
    service_file=$service_dir/domainry-code-node.service
    mkdir -p "$service_dir"
    cat > "$service_file.tmp" <<EOF
[Unit]
Description=Domainry Code Node
After=docker.service

[Service]
Type=simple
ExecStart=$destination --data-dir $data_dir --control-url $control_url --runtime-guard-file $guard_file --runtime-notification-file $notification_file --secret-endpoint $secret_endpoint --secret-token-file $secret_token_file --usage-endpoint $usage_endpoint --usage-token-file $usage_token_file
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=default.target
EOF
    mv -f "$service_file.tmp" "$service_file"
    systemctl --user daemon-reload
    systemctl --user enable --now domainry-code-node.service
    ;;
  *)
    echo "Unsupported operating system" >&2
    exit 1
    ;;
esac

echo "Domainry Code Node installed: $destination"
