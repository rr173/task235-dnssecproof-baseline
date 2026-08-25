# task235-dnssecproof — DNSSEC 否定应答证明链诊断服务

基于 Go 实现的 DNSSEC 否定应答证明链诊断后端服务，一款纯后端服务，接收抓包中的查询与资源记录，重建委派链、验证 RRSIG 签名时效、检查 NSEC/NSEC3 对被查询名称的区间覆盖，输出缺失记录或冲突签名，并发布不可变诊断快照。

## 业务闭环

1. **抓包接收**：提交查询行与资源记录文本，生成归一化记录集，按指纹幂等去重。
2. **信任锚与委派链**：登记 DNSKEY 信任锚，从锚点沿标签树重建委派路径（DS 证明）。
3. **签名时效**：对每条 RRSIG 检查 inception/expiration 窗口，支持时钟偏差容差与推断。
4. **否定覆盖**：判断 NSEC（owner, next] 或 NSEC3 哈希区间是否覆盖被查询名称，含空非终端与通配符情形。
5. **裁决与封存**：证据完整 → complete；缺覆盖/签名失效 → broken；签名无窗口 → rejected。确认后发布快照并封存。

## 状态机

- 诊断批次：`receiving → verifying → insufficient/confirmed → sealed`（confirmed 可重新验证；sealed 不可变）。
- DNS 记录：`raw → verified/expired/conflict/missing`。
- 证明链：`candidate → complete/broken/rejected`。
- 诊断快照：`draft → published → superseded`。

## 标准命令

```bash
# 构建 / 静态检查 / 测试
CGO_ENABLED=0 GOTOOLCHAIN=local go build ./...
CGO_ENABLED=0 GOTOOLCHAIN=local go vet   ./...
CGO_ENABLED=0 GOTOOLCHAIN=local go test  ./...

# 自检（全闭环 + 重启恢复）
go run ./cmd/dnssecproof --smoke-test

# 启动 HTTP 服务
go run ./cmd/dnssecproof --addr :8080 --db dnssecproof.db
```

## API 入口（/api 前缀）

- 健康与统计：`GET /api/health`、`GET /api/stats`
- 抓包：`POST /api/captures`、`GET /api/captures`、`GET /api/captures/{id}`、`POST /api/captures/{id}/records`
- 验证：`POST /api/captures/{id}/verify`、`GET /api/captures/{id}/proof`、`GET /api/captures/{id}/coverage`、`GET /api/captures/{id}/signatures`、`POST /api/captures/{id}/clock`、`GET /api/captures/{id}/evidence`、`POST /api/captures/{id}/seal`
- 信任锚：`POST/GET /api/captures/{id}/anchors`、`DELETE /api/captures/{id}/anchors/{anchorId}`、`POST /api/captures/{id}/anchors/{anchorId}/deactivate`
- 快照：`POST/GET /api/captures/{id}/snapshots`、`GET /api/snapshots/{snapId}`、`POST /api/snapshots/{snapId}/supersede`

## 持久化

SQLite（`modernc.org/sqlite` 纯 Go 驱动，CGO 无关）：表 `captures` / `records` / `anchors` / `proof_paths` / `snapshots` / `evidence`。重启后恢复未完成链验证；抓包指纹幂等；封存快照保留时效基准。
