基于 Go 实现的 DNSSEC 否定应答证明链诊断 Web 项目，一款后端服务，重建委派链、验证 RRSIG 签名时效、检查 NSEC/NSEC3 对被查询名称的区间覆盖并发布不可变诊断快照。

# BENZHI 评测说明 — task235-dnssecproof

## 评测构建命令

```bash
bash build_benzhi_docker.sh docker-baseline-env linux/amd64
bash build_benzhi_docker.sh docker-baseline-env linux/arm64
```

## 双架构 smoke 契约

容器 ENTRYPOINT 固定为 `/out/dnssecproof`，默认 CMD 为 `--smoke-test`。
评测仅传 flag、不追加路径参数：

```bash
docker run --rm --platform linux/amd64  docker-baseline-env:amd64  --smoke-test
docker run --rm --platform linux/arm64  docker-baseline-env:arm64  --smoke-test
```

## API 入口

所有路由以 `/api` 前缀暴露（健康检查 `GET /api/health`、抓包 `POST /api/captures`、
验证 `POST /api/captures/{id}/verify`、覆盖详情 `GET /api/captures/{id}/coverage`、
签名时效 `GET /api/captures/{id}/signatures`、快照发布 `POST /api/captures/{id}/snapshots` 等）。

## 持久化

SQLite（`modernc.org/sqlite` 纯 Go 驱动，CGO 无关），建表：captures / records /
anchors / proof_paths / snapshots / evidence。重启后恢复未完成链验证，
抓包指纹幂等，封存快照保留时效基准。
