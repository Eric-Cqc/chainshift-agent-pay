# ChainShift · 供应链证据与付款门禁

本地演示使用虚构的工业芯片订单、模拟资金和临时签发人。两个案例共享同一套财务规则，前端由 Gemini 编写，账务与操作结果来自本机服务。默认读取 Ollama 中的 qwen3:8b。

## 启动

依赖 Python 3.11+、OpenSSH ssh-keygen、OpenSSL、Poppler 的 pdftotext 和本机 Ollama。若 qwen3:8b 未安装，先在 Ollama 安装模型。

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m unittest -v
.venv/bin/python app.py
```

打开 http://127.0.0.1:8876。复盘可保留默认的 `.state/`。重复完整演练时使用一个新目录。

```sh
CHAINSHIFT_STATE="$(mktemp -d)" .venv/bin/python app.py
```

## 双组织联调

在同一个本机终端执行以下命令，独立于默认演示数据目录。另开终端给各操作者生成 15 分钟内有效的一次性角色码，按界面输入。角色可用 `buyer`、`warehouse`、`finance`、`agent` 与无案件权限的 `outside-audit`。

```sh
CHAINSHIFT_ROLE_DIR="$(mktemp -d)"
printf '%s\n' "$CHAINSHIFT_ROLE_DIR"
CHAINSHIFT_ACCESS=roles CHAINSHIFT_STATE="$CHAINSHIFT_ROLE_DIR" CHAINSHIFT_PORT=8883 .venv/bin/python app.py
# 在另一终端，替换为上面打印的实际目录
.venv/bin/python roles.py /path/to/local-role-state finance
```

打开 http://127.0.0.1:8883。顺序为财务审批异常案 v1、采购发起取证、仓库签发、财务尝试原放行并收到 409、采购授权复检、Agent 执行与查单。每次切换前断开当前会话。服务端以登录身份和案件成员表授权，仓库与 Agent 仅能访问异常案；跨组织观察者无案件访问权。角色模式启动时没有预先审批。单人快速演示仍使用默认模式和独立账本。

## 运营指标

采购和财务登录后可打开「运营指标」，从另一个案卷操作完成后点击「刷新指标」。面板使用 `GET /api/operations/metrics` 的账本快照。模拟异常闭环要求旧审批被阻断且复检签名报告已交付。生产北极星在本机标为待实测。点击案卷可关闭面板并切换到对应订单。

## 独立仓库签发

在仓库端保管 OpenSSH Ed25519 测试密钥。买方只接收独立核验过的 `.pub` 公钥，并使用新的模拟账本。下例在 Docker Desktop 中保持买方服务只发布到本机，容器连宿主上的 Ollama，仓库私钥不进入构建目录或容器。

```sh
docker build --tag chainshift-partner:local .
docker volume create chainshift-partner-local-state
docker run -d --name chainshift-partner-local --read-only --tmpfs /tmp:rw,nosuid,nodev,size=32m \
  --cap-drop=ALL --security-opt=no-new-privileges:true -p 127.0.0.1:8884:8876 \
  --mount type=volume,source=chainshift-partner-local-state,target=/state \
  --mount type=bind,source=/absolute/path/to/warehouse.pub,target=/trust/warehouse.pub,readonly \
  -e CHAINSHIFT_ACCESS=roles -e CHAINSHIFT_WAREHOUSE_PUBLIC_KEY=/trust/warehouse.pub chainshift-partner:local
docker exec chainshift-partner-local python roles.py /state warehouse
```

在 http://127.0.0.1:8884 使用对应角色登录。财务审批、采购取证后，仓库在证据面板下载 JSON 申请，核对批次、数量、收货单及源文件摘要。签发操作在持有仓库私钥的环境完成，返回的签名 JSON 由仓库上传。申请 10 分钟内有效，内容包含此次案件、窗口、证据版本、授权身份和源文件摘要。相同签名提交重试重放现有结果，其他申请不能重复应用已完成的冲正。

```sh
python partner_signer.py warehouse-challenge.json /path/to/warehouse-private-key warehouse-response.json --confirm-reviewed
python partner_verify.py warehouse-proof.json /path/to/warehouse.pub --source-dir fixtures
```

有案件权限者可读取 `GET /api/cases/{id}/warehouse/proof`，保存为 `warehouse-proof.json`。验证时使用从仓库独立获得并核验过的公钥。第二条命令同时对照源文件的真实字节，不要求仓库私钥。改变仓库公钥需要另建本地账本，当前没有生产轮换服务。

### 接收新案卷

独立仓库模式下，仓库角色可向 `POST /api/cases/SIM-PO-9202/evidence/packets` 提交 JSON。顶层字段为 `previous_packet_id` 和 `files`。首次提交时前者为 `null`，后续填当前案卷 ID。文件条目包含 `name`、`role`（`warehouse` 或 `supplier`）和标准 Base64 编码的 `content_b64`。未签发阶段可补交案卷。每批原件合计不超过 2 MB，最多 12 份文件，每案最多保存 12 批。案卷必须包含仓库原件，供应商材料只能提供背景。

通过同路径的 `GET` 读取按递减版本排列的案卷清单。可按 `GET /api/cases/SIM-PO-9202/evidence/packets/{packet_id}/{name}` 请求历史原件。仓库、采购和财务可以读取这两类接口，Gemini 工作台也在证据区提供「案卷版本」。只有仓库角色可以选择来源、提交原件。新案卷保存后，现有的取证动作直接读取新版本，旧草稿和签发申请不能再用于签发。正式财务修订仍需要仓库独立签发。

## 演示

1. 正案 `SIM-PO-9201` 的 100 件均已验收，先前付 ¥300 万，按当前证据执行 ¥700 万模拟尾款放行。
2. 切换异常案 `SIM-PO-9202`，显示已审批的 ¥100 万尾款。触发 Agent 从英文质检 PDF、仓库 CSV 和中文邮件处理更正。查看 PDF 页行、原文及相邻批次。草稿生成后金额不变。
3. 由演示仓库角色复核签发 40 件收货撤回。最新可送审尾款 ¥0，发票争议 ¥1,000 万，未抵预付 ¥300 万。
4. 再试旧审批，服务端返回 409。查看 v1 的 ¥100 万并刷新恢复 v2。若先执行放行再签更正，已记录回执应保留并标为待对账。
5. 从异常案办理独立复检。买方以 ¥990、一次、10 分钟授权指定模拟商户。发起付款后显示状态未知，随后查单。确认订单、金额、币种、商户和报告摘要后才交付。原货款仍被冻结。

## 已实现的边界

- 模型只提出候选。先根据服务器配置的来源角色、订单行、收货单、批次限定相关段落，再根据原文和数量验证候选；候选本身没有改变账本的权限。当前支持可提取文本的 PDF、固定字段 CSV、含纯文本正文的 EML 和 UTF-8 TXT；模拟菜单固定读取包内文件。
- 模拟仓库签发与 Agent 独立。按案件、币种、签发人和凭证内容验签，将签发摘要与账务修订一起保存。放行时在 SQLite 事务内检查新鲜度、审批金额和请求幂等性。
- `/api/cases/{case_id}`，可传 `?revision=1`。本地演示动作位于同一路径后缀 `/demo/extract`、`/demo/issue`、`/demo/release`。API 绑定回环地址，浏览器写操作限同源。本地操作员模拟多个角色，产品化需要组织身份、跨组织密钥管理、真正付款端及回执对账。
- 复检报价端点是 `GET /api/cases/{case_id}/inspection`。其下 `POST /authorize`、`POST /execute`、`POST /reconcile` 使用独立的模拟商户账本。模拟已提交但回包丢失时，通过主动查单确认付款结果。若进程在提交至商户之前崩溃，本地模拟商户在授权仍有效且原订单未结算时支持用同一订单号恢复请求。
- 报价的 `discovery` 包含案卷约束、合格商户、淘汰原因和推荐报价。先按能力、数量、预算、时效及可用性过滤，再按交付时效和金额排序。采购可以在角色工作台明示选定某个报价。动态报价绑定案件证据和有效期，授权后把实际报价原样保存，付款和交付始终读取原报价。已有固定报价订单可以照常查单。
- 复检对账先持久化付款回执，再核对独立的商户履约记录及报告摘要。用 `CHAINSHIFT_DELAY_REINSPECTION=1` 启动角色版时，第一次查单会显示 `paid_awaiting_delivery`；下一次查单匹配交易号、商户、案件和批次后，才成为 `delivered`。重复执行保持同一付款单号。
- 本机 RSA2 通知演练需显式设置 `CHAINSHIFT_SIM_PAYMENT_PUBLIC_KEY` 指向独立生成的测试公钥。仅模拟应用和平台可向 `POST /api/payments/alipay/notify` 提交签名表单，成功表示通知已验证并持久化。有效通知不会直接改变付款或交付状态，冲突时暂停自动交付，查不到原交易时也不会重复发起扣款。
- 独立实验室原件模式需启用角色访问，并设置 `CHAINSHIFT_SIM_REPORT_PUBLIC_KEY` 为合成实验室的 OpenSSH Ed25519 测试公钥。默认绑定 `SIM-REGIONAL-LAB`，也可用 `CHAINSHIFT_SIM_REPORT_MERCHANT_ID` 指定模拟目录中的其他商户。新报价绑定实验室公钥。付款确认后停在待交付，只有采购提交该商户已签 PDF 封装才可交付。报告与证明分别从 `/api/cases/{case_id}/inspection/report` 和其 `/proof` 下载。封装可通过 `python lab_report.py sign --help` 生成，原件和证明用 `python lab_report.py verify` 独立核验。
- `delegation_contract.py` 是按公开接口整理的本地报文契约。只向独立模拟账本发送合成业务，实例化时不会连接支付宝。前端 `/authorize` 产生的授权仅适用于模拟，正式用户授权、官方 SDK 验签和商户签约需要另行接入。
- `python evaluate_intake.py` 使用五个合成文件变体复跑取证验证。固定格式规则也是对照组。
- `python benchmark_evidence_review.py` 对合成的 12 个案卷重跑跨格式对照并输出 JSON。规则基线与模型使用同一组案卷。

## 竞赛口径

[支付宝委托支付接入说明](https://aipay.alipay.com/docs/agent-pay/delegation-pay.html)规定用户先授权金额、次数和有效期，标准版产品需完成签约，当前说明此产品不支持沙箱调试。ChainShift 的本地回执用于验证业务逻辑。实际 Agent Pay 演示需要与签约和授权相匹配的真实商户、交易结果及履约回执。应优先验证 Agent 按新授权代买第三方复检服务，独立于被冻结的原货款。

## System Architecture

![System Architecture](docs/architecture-diagram.png)
