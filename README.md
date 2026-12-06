# domainry-code-node

Domainry 编码 Workspace 的本地/云端节点守护进程。第一版只实现 Docker Runtime Driver。

安全边界：

- Node Daemon 是唯一接触 Docker 的高权限进程。
- Runtime 只接收 Docker 命名 Volume，协议中没有 Host Path 字段。
- Runtime 不挂载 Docker Socket，删除 Runtime 默认保留 Workspace Volume。
- 每个 Workspace 同时只允许一个可写 Runtime，所有命令校验 fencing token。
- 本地 API 固定监听 `127.0.0.1:31888`，Runtime 内部服务固定使用 `3000`。
- 本地 Runtime 命令要求 `X-Domainry-Node-Token`；Token 固定保存在数据目录的 `node-api-token`，Unix 权限为 `0600`，只允许 Desktop 原生壳读取。
- Node 通过 Heartbeat 上报 Runtime 观测状态，并为可用 Runtime 分别刷新普通客户端和 Control 专用的 60 秒 HMAC 访问票据；Control 专用票据不会通过连接 API 返回客户端，长期 Runtime 密钥不离开 Node。
- Runtime 长期访问密钥、模型 Provider 凭据和 Git 凭据都不进入容器环境变量或 Workspace Volume；Control 下发 Environment 冻结的外部 Coding Agent Provider/模式以及企业模型路由与 Secret Reference，Node 用独立服务身份签发并兑换短期一次性 Secret Lease，同时签发作用域绑定的 Usage Runtime Grant，再通过一次性 `0600` 引导文件注入 Runtime。Goose 在开放端口前读入进程内存并立即删除该文件。私有 Git 只接受无凭据 HTTPS Clone URL；Node 校验 `git_https_basic` Secret 的 `git_host` 与可选 `repository_path` 作用域，Runtime 通过 `/tmp` 内存 credential-cache 完成首次 Clone 后立即清除。后续启动只核对 origin，不再兑换 Git Secret；`.git/info/exclude` 隔离 `.domainry/` 运行状态。
- Node 通过容器内活动接口上报活跃 Run 数；休眠时先让 Runtime 原子禁止新 Run，再确认没有活跃 Run 并持久化带 `event_sequence` 的安全检查点，之后才停止容器。
- Node 只会在 Runtime 已停止且检查点完全一致时创建 Workspace 快照；快照以只读方式流式读取命名 Volume，原子写入数据目录下的 `snapshots/*.tar`，并记录 SHA-256 和大小。
- macOS、Linux 和 Windows 在存在活跃 Agent Run 时由 Node 抑制宿主机自动休眠；Run 结束后立即释放抑制。
- Node 的 Ed25519 私钥固定保存在数据目录的 `node-signing-key`（Unix `0600`）；注册和 Heartbeat 都签名，Control 会锁定首次登记的公钥。
- `workspaceDiskBytes>0` 只允许使用显式配置的硬配额 Docker Volume Driver；Node 会校验 Volume Driver、Workspace 所有权、配额字节数和配额模式，拒绝复用旧的无配额 Volume。
- Control 返回 Relay 接入票据时，Node 主动建立出站 WebSocket 隧道并持续刷新票据；无需给本地/企业 Node 开入站端口。Node 使用最近几轮仍有效的 Runtime 短期访问票据解密 Client 请求，Relay 服务本身只转发密文。

启动：

先创建 Node 调用 Guard、Secret、Usage 的三份独立服务 Token，以及 Runtime 向 Console 发布编码生命周期事件的全局应用凭据，权限必须为 `0600`。外部 Coding Agent Provider 与执行模式由不可变 Environment Blueprint 冻结；模型 Provider、模型与非敏感参数由 Control 调用 `domainry-model` 路由。Provider 凭据保存在 `domainry-secret`，不再存在 Node 级固定 Provider 文件。事件凭据只由 Node 通过一次性引导写入 Runtime 内存，Runtime 再向 Identity 交换短期、Tenant 绑定且只有 `console.code_events.publish` grant 的服务 Token。

```bash
printf '%s\n' 'replace-with-guard-service-token' > ~/.domainry-code-node/guard-service-token
printf '%s\n' 'replace-with-32-byte-base64url-runtime-conversation-public-key' > ~/.domainry-code-node/runtime-conversation-public-key
printf '%s\n' 'replace-with-secret-service-token' > ~/.domainry-code-node/secret-service-token
printf '%s\n' 'replace-with-usage-service-token' > ~/.domainry-code-node/usage-service-token
printf '%s\n' 'replace-with-code-event-service-credential' > ~/.domainry-code-node/code-event-service-credential
chmod 600 ~/.domainry-code-node/guard-service-token
chmod 600 ~/.domainry-code-node/runtime-conversation-public-key
chmod 600 ~/.domainry-code-node/secret-service-token ~/.domainry-code-node/usage-service-token
chmod 600 ~/.domainry-code-node/code-event-service-credential
cat > ~/.domainry-code-node/runtime-guard.json <<'JSON'
{
  "endpoint": "http://host.docker.internal:31930",
  "serviceTokenFile": "guard-service-token",
  "conversationContextPublicKeyFile": "runtime-conversation-public-key"
}
JSON
chmod 600 ~/.domainry-code-node/runtime-guard.json
cat > ~/.domainry-code-node/runtime-notification.json <<'JSON'
{
  "identityEndpoint": "http://host.docker.internal:31800",
  "eventEndpoint": "http://host.docker.internal:31800/console-code-events/v1/events",
  "applicationKey": "domainry-runtime",
  "audience": "domainry-console",
  "serviceCredentialFile": "code-event-service-credential"
}
JSON
chmod 600 ~/.domainry-code-node/runtime-notification.json
```

当前 Workspace Runtime 拒绝 `aws_bedrock` 和 `sagemaker_tgi`，根因是这两个现有 Provider 会把 AWS 凭据重新写入进程环境，随后启动的 Agent Shell 可能继承它；在它们改为直接向 AWS SDK 注入内存凭据前不能破坏凭据隔离边界。

```bash
domainry-code-node \
  --data-dir ~/.domainry-code-node \
  --control-url http://127.0.0.1:31900 \
  --runtime-guard-file ~/.domainry-code-node/runtime-guard.json \
  --runtime-notification-file ~/.domainry-code-node/runtime-notification.json \
  --secret-token-file ~/.domainry-code-node/secret-service-token \
  --usage-token-file ~/.domainry-code-node/usage-service-token
```

云节点和企业节点必须显式声明位置，Control 不会按部署环境猜测：

```bash
domainry-code-node --control-url https://control.example.com \
  --placement cloud --cloud-provider aws --cloud-region ap-southeast-1 \
  --runtime-bind-address 0.0.0.0 --runtime-advertise-host code-node.example.com \
  --runtime-guard-file ~/.domainry-code-node/runtime-guard.json \
  --runtime-notification-file ~/.domainry-code-node/runtime-notification.json \
  --secret-endpoint https://secret.example.com --secret-token-file ~/.domainry-code-node/secret-service-token \
  --usage-endpoint https://usage.example.com --usage-token-file ~/.domainry-code-node/usage-service-token

domainry-code-node --control-url http://domainry-code-control:31900 \
  --placement enterprise --enterprise-site-id shanghai-01 \
  --enterprise-network-zone private \
  --runtime-guard-file /run/config/domainry-runtime-guard.json \
  --runtime-notification-file /run/config/domainry-runtime-notification.json \
  --secret-endpoint http://domainry-secret:31942 --secret-token-file /run/secrets/domainry-secret-node-token \
  --usage-endpoint http://host.docker.internal:31941 --usage-token-file /run/secrets/domainry-usage-node-token
```

`--runtime-bind-address` 默认是 `127.0.0.1`。只有网络策略已经限制 Runtime 端口且客户端确实需要直连时，才显式改成非回环地址；远端连接优先由后续加密 Relay 承载。

`--runtime-advertise-host` 是返回给客户端的地址；`--runtime-control-advertise-host` 是 Control 代理可信审批时使用的地址，默认与前者相同。Control 运行在容器内而客户端运行在宿主机时必须分别设置，不能把客户端可用的 `127.0.0.1` 当成 Control 容器里的回环地址。

本地开发可以把 `workspaceDiskBytes` 设为 `0`，表示不声明硬配额。企业节点要接受大于 0 的配额，必须配置一个确实实现容量限制的 Docker Volume Driver；配额选项使用 `{bytes}` 占位符，Node 在创建每个 Volume 时替换为协议中的字节数：

```bash
domainry-code-node --control-url http://domainry-code-control:31900 \
  --placement enterprise --enterprise-site-id shanghai-01 \
  --enterprise-network-zone private \
  --runtime-guard-file /run/config/domainry-runtime-guard.json \
  --runtime-notification-file /run/config/domainry-runtime-notification.json \
  --secret-endpoint http://domainry-secret:31942 --secret-token-file /run/secrets/domainry-secret-node-token \
  --usage-endpoint http://host.docker.internal:31941 --usage-token-file /run/secrets/domainry-usage-node-token \
  --workspace-volume-driver your-enterprise-volume-driver \
  --workspace-volume-quota-option 'size={bytes}' \
  --workspace-volume-option backend=workspace-storage
```

也可以使用 `DOMAINRY_WORKSPACE_VOLUME_DRIVER`、`DOMAINRY_WORKSPACE_VOLUME_QUOTA_OPTION` 和 JSON 数组格式的 `DOMAINRY_WORKSPACE_VOLUME_OPTIONS`。配置存在时 Node 才向 Control 上报硬配额能力，Control 不会把有配额的 Workspace 调度到普通本地 Volume Node。

镜像必须使用 digest 固定，例如 `domainry/code-runtime:1.0.0@sha256:...`。
Control 发布镜像发生变化后，正在运行的 Runtime 不会被中断；Workspace 下一次停止并启动时，Node 会保留命名 Volume、重建容器并切换到新 digest。回滚遵循同一规则。

发布时把已构建的二进制组装成 macOS/Linux/Windows 用户级安装包；安装器会先停止旧服务，再使用 rename 更新二进制，不会覆盖正在运行的文件内容：

```bash
./package.sh ./target/release/domainry-code-node macos aarch64
tar -xzf dist/domainry-code-node-0.1.0-macos-aarch64.tar.gz
./domainry-code-node-0.1.0-macos-aarch64/install.sh \
  https://control.example.com https://guard.example.com ./guard-service-token \
  https://console.example.com ./code-event-service-credential \
  https://secret.example.com ./secret-service-token \
  https://usage.example.com ./usage-service-token
```

Windows 包使用登录任务启动 Node，数据和密钥保存在当前用户的 `%LOCALAPPDATA%\Domainry\CodeNode`，安装器会收紧目录 ACL。先在发布机组装包：

```bash
./package.sh ./target/x86_64-pc-windows-msvc/release/domainry-code-node.exe windows x86_64
```

然后在 Windows PowerShell 中安装：

```powershell
.\domainry-code-node-0.1.0-windows-x86_64\install.ps1 `
  -ControlUrl https://control.example.com `
  -GuardEndpoint https://guard.example.com `
  -GuardServiceTokenFile .\guard-service-token `
  -ConsoleEndpoint https://console.example.com `
  -CodeEventServiceCredentialFile .\code-event-service-credential `
  -SecretEndpoint https://secret.example.com `
  -SecretServiceTokenFile .\secret-service-token `
  -UsageEndpoint https://usage.example.com `
  -UsageServiceTokenFile .\usage-service-token
```

