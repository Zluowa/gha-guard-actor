# GHAGuard Apify PPE Actor — 最小人类授权发布清单

1. 在 `projects/gha-guard-actor/` 下执行：
   ```bash
   npx apify-cli login -t "$APIFY_TOKEN"
   npx apify-cli push
   ```
2. 在 Apify Console → **Publication / Monetization** 绑定 Pay-Per-Event（对齐 `.actor/pay_per_event.json`）：
   - `apify-actor-start`: `$0.001`（平台自动计费，解锁前 5 秒免算力；代码绝不手动 charge）
   - `workflow-bundle-audit`（**Primary Event**）: `$0.05`（约 **491 次**付费调用即达 `$20` 提现线，15s 最坏净毛利 `79.73%`）
   - `workflow-security-audit`: `$0.025`（约 **962 次**付费调用即达 `$20` 提现线，15s 最坏净毛利 `79.47%`）
   - `minimalMaxTotalChargeUsd`: `$0.06`
3. 保持 **`Limited permissions`**（保障 `mcp.apify.com` 自动发现），选择实测官方枚举分类 **`DEVELOPER_TOOLS`、`AI_TOOLS`、`MCP_SERVER`**（注意为单数），勾选 Public 发布。
4. 同步将 `projects/gha-guard-actor/` 推送至公开 GitHub 仓库，基于根目录 `action.yml` 一键免费上架 **GitHub Marketplace** + 官方 **MCP Registry** (`registry.modelcontextprotocol.io`) + **Glama.ai** 反向导流。
