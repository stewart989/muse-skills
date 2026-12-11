# Muse Skills Deterministic Security Runtime

类型化技能契约引擎、零信任输入脱敏网关、哈希链运营审计与个人电脑硬件自适应后量子混合密码（Hybrid PQC）运行时。

## 核心子系统

| 模块 | 工程职责 | 关键不变量 |
| --- | --- | --- |
| `muse_skills.engines.billing` | 账单 CSV 确定性核算 | `Decimal` (`ROUND_HALF_UP`)、BOM/说明行/统计行兼容、`skipinitialspace=True`、部分退款抵扣、双路径续费识别、字典序平局裁决 |
| `muse_skills.engines.finance` | 分期现金流真实年化（IRR） | 二分法 + `math.log1p` / `math.expm1` 复利折算，精度误差 `< 1e-9`，严拒非法本金/期数/负费率 |
| `muse_skills.engines.timeliness` | 物流、候补与日程时效引擎 | 强制 `timezone-aware datetime`，驿站/柜机终态词表与反向异常词保护，逾期未完成事项保留高优告警 |
| `muse_skills.security.gateway` | 零信任输入拦截与本地脱敏 | 硬阻断会话凭据/密码/验证码并抛出 `SecurityViolationError`；ISO 7064 身份证、Luhn 银行卡、11 位手机号本地掩码 |
| `muse_skills.security.contracts` | 闭环平台边界与 HITL 门禁 | 闭环平台禁声明 `native_oauth`；高危动作硬拦截；`local_display_only_secrets` 禁外部接收方；快照强制绑定 `staleness_sla_seconds` |
| `muse_skills.security.audit` | 权限校验与防篡改审计链 | 目录 `0700` / 状态密钥 `0600` 启动校验；仅记录输入 `SHA3-256` 摘要与前序哈希链，零明文落盘 |
| `muse_skills.pqc` | 硬件自适应混合后量子加密 | `X25519 + ML-KEM-768/1024` + `HKDF-SHA3-256`、`Ed25519 + ML-DSA-65` 清单验签、`64 KB` 流式 `AES-256-GCM` / `ChaCha20-Poly1305`、`bytearray` 显式清零 |

## 验证门禁

```bash
ruff check src tools tests
mypy --strict
python -m tools.repo_lint
pytest -v
```

## 技能契约注册表（300 项）

| ID | 领域 | 技能契约名称 | 平台标识 | 接入渠道 | 时效/安全门禁 |
| --- | --- | --- | --- | --- | --- |
| 001 | 生活日常 | 京东保价 | `jd` | `user_snapshot` | `HITL, SLA=1800s` |
| 002 | 生活日常 | Gmail 邮箱管家 | `gmail` | `native_oauth` | `HITL` |
| 003 | 生活日常 | Google 日历 | `google_calendar` | `native_oauth` | `HITL` |
| 004 | 生活日常 | Outlook 邮箱和日历 | `outlook` | `native_oauth` | `HITL` |
| 005 | 生活日常 | 通讯录不用自己整理 | `google_contacts` | `native_oauth` | `HITL` |
| 006 | 生活日常 | Google 任务清单 | `google_tasks` | `native_oauth` | `HITL` |
| 007 | 生活日常 | Todoist 任务管理 | `todoist` | `native_oauth` | `HITL` |
| 008 | 生活日常 | 证件会员到期总管 | `local_workspace` | `local_compute` | `HITL` |
| 009 | 生活日常 | 快递异常件提醒 | `logistics_cabinet` | `user_snapshot` | `HITL, SLA=1800s` |
| 010 | 生活日常 | 天气突变出门提醒 | `local_workspace` | `local_compute` | `HITL` |
| 011 | 生活日常 | 孩子课程接送提醒 | `local_workspace` | `local_compute` | `HITL` |
| 012 | 生活日常 | 宠物喂食疫苗提醒 | `local_workspace` | `local_compute` | `HITL` |
| 013 | 生活日常 | 重要日子倒计时 | `local_workspace` | `local_compute` | `HITL` |
| 014 | 生活日常 | 冰箱食材过期提醒 | `local_workspace` | `local_compute` | `HITL` |
| 015 | 生活日常 | 社区停水停电预警 | `local_workspace` | `local_compute` | `HITL` |
| 016 | 生活日常 | 墨迹天气暴雨预警 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 017 | 生活日常 | 形色识花 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 018 | 生活日常 | 垃圾分类查询 | `local_workspace` | `local_compute` | `HITL` |
| 019 | 工作与效率 | Slack 讨论汇总 | `slack` | `native_oauth` | `HITL` |
| 020 | 工作与效率 | Zoom 会议不用重听 | `zoom` | `native_oauth` | `HITL` |
| 021 | 工作与效率 | Granola 会议笔记搜索 | `granola` | `native_oauth` | `HITL` |
| 022 | 工作与效率 | Asana 项目进度 | `asana` | `native_oauth` | `HITL` |
| 023 | 工作与效率 | Linear 工单跟踪 | `linear` | `native_oauth` | `HITL` |
| 024 | 工作与效率 | 约会不用记在脑子里 | `local_workspace` | `local_compute` | `HITL` |
| 025 | 工作与效率 | 重要邮件即时提醒 | `local_workspace` | `local_compute` | `HITL` |
| 026 | 工作与效率 | 开会前简报推送 | `local_workspace` | `local_compute` | `HITL` |
| 027 | 工作与效率 | 待办逾期自动催办 | `local_workspace` | `local_compute` | `HITL` |
| 028 | 工作与效率 | 项目进度日报 | `local_workspace` | `local_compute` | `HITL` |
| 029 | 工作与效率 | 共享文档被改提醒 | `local_workspace` | `local_compute` | `HITL` |
| 030 | 工作与效率 | 工单超时报警 | `local_workspace` | `local_compute` | `HITL` |
| 031 | 工作与效率 | 每周自动复盘 | `local_workspace` | `local_compute` | `HITL` |
| 032 | 工作与效率 | 腾讯文档多人填表，催填名单自动对 | `domestic_app` | `export_file` | `HITL` |
| 033 | 工作与效率 | 语雀知识库，新人入职先看目录 | `taobao` | `user_snapshot` | `HITL, SLA=1800s` |
| 034 | 工作与效率 | Boss直聘打招呼，岗位JD先拆关键词 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 035 | 工作与效率 | 脉脉求内推，人脉帖先看真假 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 036 | 工作与效率 | 百词斩和墨墨背单词，错词本就是提分本 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 037 | 工作与效率 | 粉笔模考估分，错题按模块重刷 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 038 | 工作与效率 | 驾考宝典灯光题，口诀背完还要模拟 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 039 | 工作与效率 | 企查查天眼查先查公司底细 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 040 | 工作与效率 | 学信网学历证明到期提醒 | `gov_service` | `user_snapshot` | `HITL, SLA=1800s` |
| 041 | 购物与省钱 | 购物比价找链接 | `local_workspace` | `local_compute` | `HITL` |
| 042 | 购物与省钱 | 银行账户一句话看清 | `plaid` | `native_oauth` | `HITL` |
| 043 | 购物与省钱 | Stripe 收款管理 | `stripe` | `native_oauth` | `HITL` |
| 044 | 购物与省钱 | QuickBooks 账本 | `quickbooks` | `native_oauth` | `HITL` |
| 045 | 购物与省钱 | Shopify 不会代码也能开店 | `shopify` | `native_oauth` | `HITL` |
| 046 | 购物与省钱 | Printify 按需打印 | `printify` | `native_oauth` | `HITL` |
| 047 | 购物与省钱 | 全网比价降价雷达 | `local_workspace` | `local_compute` | `HITL` |
| 048 | 购物与省钱 | 会员订阅到期预警 | `local_workspace` | `local_compute` | `HITL` |
| 049 | 购物与省钱 | 涨价续费先打招呼 | `local_workspace` | `local_compute` | `HITL` |
| 050 | 购物与省钱 | 优惠券过期前提醒 | `local_workspace` | `local_compute` | `HITL` |
| 051 | 购物与省钱 | 信用卡还款日盯防 | `finance_broker` | `user_snapshot` | `HITL, SLA=1800s` |
| 052 | 购物与省钱 | 话费流量别用超 | `telecom_carrier` | `user_snapshot` | `HITL, SLA=1800s` |
| 053 | 购物与省钱 | 机票酒店捡漏哨兵 | `local_workspace` | `local_compute` | `HITL` |
| 054 | 购物与省钱 | 水电燃气缴费别逾期 | `local_workspace` | `local_compute` | `HITL` |
| 055 | 购物与省钱 | 大麦抢演出票，实名信息先备齐 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 056 | 购物与省钱 | 猫眼电影选座，情侣座别买错排 | `meituan` | `user_snapshot` | `HITL, SLA=1800s` |
| 057 | 购物与省钱 | 蚂蚁财富基金账，涨跌消息别天天刷 | `alipay` | `user_snapshot` | `HITL, SLA=1800s` |
| 058 | 购物与省钱 | 天天基金定投日，工资日对齐不拖延 | `finance_broker` | `user_snapshot` | `HITL, SLA=1800s` |
| 059 | 购物与省钱 | 雪球大V观点，先分事实和喊单 | `finance_broker` | `user_snapshot` | `HITL, SLA=1800s` |
| 060 | 购物与省钱 | 同花顺自选股公告，财报夜里别熬夜看 | `finance_broker` | `user_snapshot` | `HITL, SLA=1800s` |
| 061 | 购物与省钱 | 信用卡账单日，四张卡别记混还款日 | `finance_broker` | `user_snapshot` | `HITL, SLA=1800s` |
| 062 | 购物与省钱 | 房贷提前还款划不划算 | `finance_broker` | `user_snapshot` | `HITL, SLA=1800s` |
| 063 | 购物与省钱 | 爱回收旧手机回血 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 064 | 经营与订单监控 | 热销款补货监控 | `local_workspace` | `local_compute` | `HITL` |
| 065 | 经营与订单监控 | 竞品降价第一时间知道 | `local_workspace` | `local_compute` | `HITL` |
| 066 | 经营与订单监控 | 推广佣金日报 | `local_workspace` | `local_compute` | `HITL` |
| 067 | 经营与订单监控 | 待发货超时预警 | `local_workspace` | `local_compute` | `HITL` |
| 068 | 经营与订单监控 | 广告花费超标报警 | `local_workspace` | `local_compute` | `HITL` |
| 069 | 经营与订单监控 | 汇率到价提醒 | `local_workspace` | `local_compute` | `HITL` |
| 070 | 经营与订单监控 | 新差评立刻知晓 | `local_workspace` | `local_compute` | `HITL` |
| 071 | 经营与订单监控 | 闲置宝贝调价提醒 | `local_workspace` | `local_compute` | `HITL` |
| 072 | 文件与云盘 | Google Drive 找文件 | `google_drive` | `native_oauth` | `HITL` |
| 073 | 文件与云盘 | Google 文档直接改 | `google_docs` | `native_oauth` | `HITL` |
| 074 | 文件与云盘 | Google 表格不用手算 | `google_sheets` | `native_oauth` | `HITL` |
| 075 | 文件与云盘 | Google 幻灯片 | `google_slides` | `native_oauth` | `HITL` |
| 076 | 文件与云盘 | Google 表单收反馈 | `google_forms` | `native_oauth` | `HITL` |
| 077 | 文件与云盘 | Dropbox 网盘 | `dropbox` | `native_oauth` | `HITL` |
| 078 | 文件与云盘 | Box 文件管理 | `box` | `native_oauth` | `HITL` |
| 079 | 文件与云盘 | Notion 笔记搜索 | `notion` | `native_oauth` | `HITL` |
| 080 | 文件与云盘 | Evernote 印象笔记 | `evernote` | `native_oauth` | `HITL` |
| 081 | 文件与云盘 | 百度网盘文件太多，用目录表定位 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 082 | 文件与云盘 | 阿里云盘照片备份，查重不用翻相册 | `taobao` | `user_snapshot` | `HITL, SLA=1800s` |
| 083 | 文件与云盘 | 夸克网盘追剧资源，收藏先整理再看 | `taobao` | `user_snapshot` | `HITL, SLA=1800s` |
| 084 | 文件与云盘 | 移动话费套餐，账单来了才知道超了 | `telecom_carrier` | `user_snapshot` | `HITL, SLA=1800s` |
| 085 | 文件与云盘 | 联通流量总不够，月底结转别浪费 | `telecom_carrier` | `user_snapshot` | `HITL, SLA=1800s` |
| 086 | 文件与云盘 | 电信宽带到期，续费前先查邻居价 | `telecom_carrier` | `user_snapshot` | `HITL, SLA=1800s` |
| 087 | 社交与内容创作 | Instagram 账号助手 | `instagram` | `native_oauth` | `HITL` |
| 088 | 社交与内容创作 | Instagram 私信 | `instagram` | `native_oauth` | `HITL` |
| 089 | 社交与内容创作 | Threads 发帖和看数据 | `threads` | `native_oauth` | `HITL` |
| 090 | 社交与内容创作 | Threads 私信 | `threads` | `native_oauth` | `HITL` |
| 091 | 社交与内容创作 | Facebook 主页管理 | `facebook` | `native_oauth` | `HITL` |
| 092 | 社交与内容创作 | Messenger 消息汇总 | `messenger` | `native_oauth` | `HITL` |
| 093 | 社交与内容创作 | Spotify 找歌建歌单 | `spotify` | `native_oauth` | `HITL` |
| 094 | 社交与内容创作 | 社交数据复盘 | `local_workspace` | `local_compute` | `HITL` |
| 095 | 社交与内容创作 | Meta 广告助手 | `meta_ads` | `native_oauth` | `HITL` |
| 096 | 社交与内容创作 | Klaviyo 邮件营销 | `klaviyo` | `native_oauth` | `HITL` |
| 097 | 社交与内容创作 | 每日选题清单 | `local_workspace` | `local_compute` | `HITL` |
| 098 | 社交与内容创作 | 评论区问题日报 | `local_workspace` | `local_compute` | `HITL` |
| 099 | 社交与内容创作 | 账号数据早报 | `local_workspace` | `local_compute` | `HITL` |
| 100 | 社交与内容创作 | 对标账号动态监控 | `local_workspace` | `local_compute` | `HITL` |
| 101 | 社交与内容创作 | 灵感素材自动归档 | `local_workspace` | `local_compute` | `HITL` |
| 102 | 社交与内容创作 | 全网提及监控 | `local_workspace` | `local_compute` | `HITL` |
| 103 | 社交与内容创作 | 存稿不足预警 | `local_workspace` | `local_compute` | `HITL` |
| 104 | 出行与预订 | 机票酒店一句话预订 | `local_workspace` | `local_compute` | `HITL` |
| 105 | 出行与预订 | 航班动态不用刷 | `local_workspace` | `local_compute` | `HITL` |
| 106 | 出行与预订 | 机票捡漏和盯价 | `local_workspace` | `local_compute` | `HITL` |
| 107 | 出行与预订 | OpenTable 订餐厅 | `local_workspace` | `local_compute` | `HITL` |
| 108 | 出行与预订 | 演出球赛抢票先看座 | `local_workspace` | `local_compute` | `HITL` |
| 109 | 出行与预订 | 旅行规划不用做攻略 | `local_workspace` | `local_compute` | `HITL` |
| 110 | 出行与预订 | 附近找店不用翻地图 | `local_workspace` | `local_compute` | `HITL` |
| 111 | 出行与预订 | Calendly 约时间 | `local_workspace` | `local_compute` | `HITL` |
| 112 | 出行与预订 | 滴滴打车发票，一个月行程一次开齐 | `local_workspace` | `local_compute` | `HITL` |
| 113 | 出行与预订 | 哈啰单车月卡，短途到底骑还是走先算 | `local_workspace` | `local_compute` | `HITL` |
| 114 | 出行与预订 | 华住会积分房，周末房先查可兑日期 | `local_workspace` | `local_compute` | `HITL` |
| 115 | 出行与预订 | 神州租车异地还车，还车费先算进预算 | `local_workspace` | `local_compute` | `HITL` |
| 116 | 出行与预订 | 得物买鞋验货，真假先看鉴定说明 | `local_workspace` | `local_compute` | `HITL` |
| 117 | 出行与预订 | 什么值得买爆料，好价先查历史低价 | `local_workspace` | `local_compute` | `HITL` |
| 118 | 出行与预订 | 唯品会品牌特卖，清仓款先看退换 | `local_workspace` | `local_compute` | `HITL` |
| 119 | 出行与预订 | 团油加油特来电充电比价 | `local_workspace` | `local_compute` | `HITL` |
| 120 | 健康与运动 | Apple 健康直接问 | `apple_health` | `native_oauth` | `HITL` |
| 121 | 健康与运动 | 安卓健康 Health Connect | `local_workspace` | `local_compute` | `HITL` |
| 122 | 健康与运动 | Withings 体重和睡眠 | `local_workspace` | `local_compute` | `HITL` |
| 123 | 健康与运动 | Peloton 健身课预约 | `local_workspace` | `local_compute` | `HITL` |
| 124 | 健康与运动 | 体检报告看不懂 | `local_workspace` | `local_compute` | `HITL` |
| 125 | 健康与运动 | 病历用药一句话查 | `local_workspace` | `local_compute` | `HITL` |
| 126 | 健康与运动 | 吃药到点提醒 | `local_workspace` | `local_compute` | `HITL` |
| 127 | 健康与运动 | 睡眠不达标第二天提醒 | `local_workspace` | `local_compute` | `HITL` |
| 128 | 健康与运动 | 久坐步数没达标提醒 | `local_workspace` | `local_compute` | `HITL` |
| 129 | 健康与运动 | 复查疫苗到期提醒 | `local_workspace` | `local_compute` | `HITL` |
| 130 | 健康与运动 | 体重趋势异常提醒 | `local_workspace` | `local_compute` | `HITL` |
| 131 | 健康与运动 | 空气不好出门提醒 | `local_workspace` | `local_compute` | `HITL` |
| 132 | 健康与运动 | 喝水运动周报 | `local_workspace` | `local_compute` | `HITL` |
| 133 | 健康与运动 | Keep训练计划，膝盖疼先降强度 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 134 | 健康与运动 | 薄荷健康记饮食，拍照估热量别当真秤 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 135 | 健康与运动 | 亲宝宝生长曲线，疫苗本拍照存档 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 136 | 健康与运动 | 贝壳找房砍价，成交价先看同小区 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 137 | 健康与运动 | 自如租房合同，退租扣费条款先标红 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 138 | 健康与运动 | 懂车帝对比油耗，车主口碑分开看 | `douyin` | `user_snapshot` | `HITL, SLA=1800s` |
| 139 | 健康与运动 | 途虎养车预约，保养项目别被加项 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 140 | 健康与运动 | 献血证疫苗接种电子台账 | `local_workspace` | `local_compute` | `HITL` |
| 141 | 本土生活服务 | 微信聊天记录找东西（局部截图提取） | `wechat` | `user_snapshot` | `HITL, SLA=1800s` |
| 142 | 本土生活服务 | 微信账单对账（离线导出核算） | `wechat` | `export_file` | `HITL` |
| 143 | 本土生活服务 | 支付宝账单分类（离线导出核算） | `alipay` | `export_file` | `HITL` |
| 144 | 本土生活服务 | 12306 抢票盯候补（快照时效核验） | `12306` | `user_snapshot` | `HITL, SLA=900s` |
| 145 | 本土生活服务 | 高德打车记录报销，不用一张张截行程单 | `taobao` | `export_file` | `HITL` |
| 146 | 本土生活服务 | 美团外卖复购，历史订单帮你拼菜单 | `meituan` | `user_snapshot` | `HITL, SLA=1800s` |
| 147 | 本土生活服务 | 淘宝订单对账，确认收货邮件就是账本 | `taobao` | `export_file` | `HITL` |
| 148 | 本土生活服务 | 拼多多砍价链接，先帮你算值不值得砍 | `pinduoduo` | `user_snapshot` | `HITL, SLA=1800s` |
| 149 | 本土生活服务 | 抖音刷到的好东西，先存下来别冲动买 | `douyin` | `user_snapshot` | `HITL, SLA=1800s` |
| 150 | 本土生活服务 | 小红书攻略去水分，评论区才是正文 | `xiaohongshu` | `user_snapshot` | `HITL, SLA=1800s` |
| 151 | 本土生活服务 | B站长视频不用全看完，字幕就是捷径 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 152 | 本土生活服务 | 知乎高赞先看反对，省得被带节奏 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 153 | 本土生活服务 | 豆瓣书影音清单，评分先去一遍水 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 154 | 本土生活服务 | 百度网盘找文件，链接汇总成目录 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 155 | 本土生活服务 | 网易云歌单导出，换平台不用重建 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 156 | 本土生活服务 | 微博热搜吃瓜，先帮你分清真假时间线 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 157 | 本土生活服务 | 闲鱼淘二手，先帮你看卖家靠不靠谱 | `taobao` | `user_snapshot` | `HITL, SLA=1800s` |
| 158 | 本土生活服务 | 大众点评选店，必吃榜先去一遍刷单味 | `meituan` | `user_snapshot` | `HITL, SLA=1800s` |
| 159 | 本土生活服务 | 携程改签退票，先算清要亏多少 | `domestic_app` | `export_file` | `HITL` |
| 160 | 本土生活服务 | 企业微信和钉钉通知，先帮你写成不挨骂版 | `wechat` | `user_snapshot` | `HITL, SLA=1800s` |
| 161 | 本土生活服务 | 交管12123违章，照片先看清再处理 | `gov_service` | `user_snapshot` | `HITL, SLA=1800s` |
| 162 | 本土生活服务 | 个税专项扣除，材料清单别等申报才找 | `gov_service` | `user_snapshot` | `HITL, SLA=1800s` |
| 163 | 本土生活服务 | 医保余额和定点，换城市先问清 | `gov_service` | `user_snapshot` | `HITL, SLA=1800s` |
| 164 | 本土生活服务 | 公积金提取条件，跑窗口前先对清单 | `gov_service` | `user_snapshot` | `HITL, SLA=1800s` |
| 165 | 本土生活服务 | 社保缴费记录，换工作别断缴 | `gov_service` | `user_snapshot` | `HITL, SLA=1800s` |
| 166 | 本土生活服务 | 水电煤宽带缴费，户号存好不再翻箱 | `local_workspace` | `local_compute` | `HITL` |
| 167 | 本土生活服务 | 菜鸟驿站取件，取件码攒一屏 | `logistics_cabinet` | `user_snapshot` | `HITL, LOCAL_STDOUT_ONLY, SLA=1800s` |
| 168 | 本土生活服务 | 顺丰寄贵重件，保价和时效先算清 | `logistics_cabinet` | `user_snapshot` | `HITL, SLA=1800s` |
| 169 | 本土生活服务 | 丰巢超时费，柜子满了别白跑 | `logistics_cabinet` | `user_snapshot` | `HITL, LOCAL_STDOUT_ONLY, SLA=1800s` |
| 170 | 本土生活服务 | 饿了么凑满减，购物车帮你配齐 | `taobao` | `user_snapshot` | `HITL, SLA=1800s` |
| 171 | 本土生活服务 | 叮咚买菜周计划，冰箱有啥先盘清 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 172 | 本土生活服务 | 盒马鲜生会员日，囤货清单别冲动 | `taobao` | `user_snapshot` | `HITL, SLA=1800s` |
| 173 | 本土生活服务 | 朴朴超市半小时达，加急费算明白 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 174 | 本土生活服务 | 爱奇艺腾讯优酷芒果，会员自动续费大扫除 | `domestic_app` | `export_file` | `HITL` |
| 175 | 本土生活服务 | QQ音乐绿钻歌单，付费歌先下好 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 176 | 本土生活服务 | 喜马拉雅买课，完播率低先听试听 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 177 | 本土生活服务 | 小宇宙播客时间戳，长节目先看重点 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 178 | 本土生活服务 | 得到课程笔记，听完就忘先沉淀 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 179 | 本土生活服务 | 微信读书划线，导出成自己的卡片 | `wechat` | `export_file` | `HITL` |
| 180 | 本土生活服务 | 丁香医生问诊，症状描述先写清时间线 | `medical_platform` | `user_snapshot` | `HITL, SLA=1800s` |
| 181 | 本土生活服务 | 好大夫在线找科室，挂号前先对症状 | `medical_platform` | `user_snapshot` | `HITL, SLA=1800s` |
| 182 | 本土生活服务 | 叮当快药深夜买药，处方药别想绕过审核 | `medical_platform` | `user_snapshot` | `HITL, SLA=1800s` |
| 183 | 本土生活服务 | 爱康国宾体检套餐，加项别被忽悠多花 | `medical_platform` | `user_snapshot` | `HITL, SLA=1800s` |
| 184 | 本土生活服务 | 水滴保投保前，健康告知逐条对 | `finance_broker` | `user_snapshot` | `HITL, SLA=1800s` |
| 185 | 本土生活服务 | 天鹅到家保洁预约，计价先问清 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 186 | 本土生活服务 | 啄木鸟维修报价，师傅上门前先有底价 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 187 | 本土生活服务 | 社区促销帖价格真实性核验 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 188 | 本土生活服务 | Steam和TapTap愿望单，史低提醒别错过 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 189 | 本土生活服务 | 飞猪去哪儿同程捡漏票，出票再三确认 | `taobao` | `user_snapshot` | `HITL, SLA=1800s` |
| 190 | 本土生活服务 | 快手直播商品冷静期与重复购买核对 | `kuaishou` | `user_snapshot` | `HITL, SLA=1800s` |
| 191 | 本土生活服务 | QQ邮箱和163邮箱大附件，过期先提醒 | `domestic_app` | `user_snapshot` | `HITL, SLA=1800s` |
| 192 | 本土生活服务 | 京东白条账单，分期费率算成真年化 | `jd` | `user_snapshot` | `HITL, SLA=1800s` |
| 193 | 本土生活服务 | 移民局12367护照续签别过期 | `gov_service` | `user_snapshot` | `HITL, SLA=1800s` |
| 194 | 本土生活服务 | 医保异地备案 | `gov_service` | `user_snapshot` | `HITL, SLA=1800s` |
| 195 | 开发与建站 | GitHub 仓库不用自己翻 | `github` | `native_oauth` | `HITL` |
| 196 | 开发与建站 | Vercel 网站部署盯着 | `vercel` | `native_oauth` | `HITL` |
| 197 | 开发与建站 | Lovable 说一句话做网站 | `lovable` | `native_oauth` | `HITL` |
| 198 | 开发与建站 | Replit 在线写应用 | `replit` | `native_oauth` | `HITL` |
| 199 | 开发与建站 | Figma 设计稿看懂再开发 | `figma` | `native_oauth` | `HITL` |
| 200 | 开发与建站 | Canva 做图不用学 PS | `canva` | `native_oauth` | `HITL` |
| 201 | 开发与建站 | 自己造一个新技能 | `local_workspace` | `local_compute` | `HITL` |
| 202 | 智能设备与创作 | Hue 灯光一句话控制 | `philips_hue` | `native_oauth` | `HITL` |
| 203 | 智能设备与创作 | Tesla 车况不用开应用 | `tessie` | `native_oauth` | `HITL` |
| 204 | 智能设备与创作 | Tailscale 远程连家里设备 | `tailscale` | `native_oauth` | `HITL` |
| 205 | 智能设备与创作 | 相册找照片不用翻 | `local_workspace` | `local_compute` | `HITL` |
| 206 | 智能设备与创作 | 图片搜索找素材 | `local_workspace` | `local_compute` | `HITL` |
| 207 | 智能设备与创作 | 播客一句话生成 | `local_workspace` | `local_compute` | `HITL` |
| 208 | 智能设备与创作 | 文字转语音 | `local_workspace` | `local_compute` | `HITL` |
| 209 | 智能设备与创作 | Zapier 连接几千个应用 | `zapier` | `native_oauth` | `HITL` |
| 210 | 智能设备与创作 | 让 Muse 忘掉一件事 | `local_workspace` | `local_compute` | `HITL` |
| 211 | 智能设备与创作 | 锁屏一键晨间战报，到床头就能看 | `local_workspace` | `local_compute` | `HITL` |
| 212 | 智能设备与创作 | 喊一声Siri记闪念，开车走路都能存 | `local_workspace` | `local_compute` | `HITL` |
| 213 | 智能设备与创作 | 到公司自动开专注，手机自己安静下来 | `local_workspace` | `local_compute` | `HITL` |
| 214 | 智能设备与创作 | 睡前一键复盘，今天的事睡前清掉 | `local_workspace` | `local_compute` | `HITL` |
| 215 | 智能设备与创作 | 截图一键存待办，海报上的事别再忘 | `local_workspace` | `local_compute` | `HITL` |
| 216 | 智能设备与创作 | 一键查快递，取件码不用翻短信 | `logistics_cabinet` | `user_snapshot` | `HITL, LOCAL_STDOUT_ONLY, SLA=1800s` |
| 217 | 智能设备与创作 | 通勤一键歌单日程全就位，戴耳机就走 | `local_workspace` | `local_compute` | `HITL` |
| 218 | 智能设备与创作 | 会议一键纪要，录完自动出待办 | `local_workspace` | `local_compute` | `HITL` |
| 219 | 智能设备与创作 | 一键翻译朗读，出国点菜举手机就行 | `local_workspace` | `local_compute` | `HITL` |
| 220 | 智能设备与创作 | 孩子放学一键确认，接送不再群里刷屏 | `local_workspace` | `local_compute` | `HITL` |
| 221 | 智能设备与创作 | 一键报销拍发票，攒着月底才弄最乱 | `local_workspace` | `local_compute` | `HITL` |
| 222 | 智能设备与创作 | 睡前故事一键生成，娃点名要听新的 | `local_workspace` | `local_compute` | `HITL` |
| 223 | 智能设备与创作 | 运动一键开练，数据自动回看 | `local_workspace` | `local_compute` | `HITL` |
| 224 | 智能设备与创作 | 专注番茄一键开，手机自己锁上 | `local_workspace` | `local_compute` | `HITL` |
| 225 | 智能设备与创作 | 到家一键开灯报菜，玄关不用摸黑 | `local_workspace` | `local_compute` | `HITL` |
| 226 | 智能设备与创作 | 图文草稿本地生成与人工确认发布 | `xiaohongshu` | `user_snapshot` | `HITL, SLA=1800s` |
| 227 | 智能设备与创作 | 家人定位一键问，平安不用夺命连环问 | `local_workspace` | `local_compute` | `HITL` |
| 228 | 智能设备与创作 | 睡前关灯故事白噪音，一句话全停 | `local_workspace` | `local_compute` | `HITL` |
| 229 | 分人群推荐 | 打工人晨间战报，五分钟知道今天打哪仗 | `local_workspace` | `local_compute` | `HITL` |
| 230 | 分人群推荐 | 打工人周报不用周五现编 | `local_workspace` | `local_compute` | `HITL` |
| 231 | 分人群推荐 | 宝妈辅食计划不用天天查 | `local_workspace` | `local_compute` | `HITL` |
| 232 | 分人群推荐 | 奶爸疫苗本不用靠脑子记 | `local_workspace` | `local_compute` | `HITL` |
| 233 | 分人群推荐 | 学生党DDL盯防，作业不拖到最后一晚 | `local_workspace` | `local_compute` | `HITL` |
| 234 | 分人群推荐 | 学生党错题本不用手抄 | `local_workspace` | `local_compute` | `HITL` |
| 235 | 分人群推荐 | 自由职业报价单不用算半天 | `local_workspace` | `local_compute` | `HITL` |
| 236 | 分人群推荐 | 自由职业催款不用自己开口 | `local_workspace` | `local_compute` | `HITL` |
| 237 | 分人群推荐 | 跨境卖家差评不用逐条翻译 | `local_workspace` | `local_compute` | `HITL` |
| 238 | 分人群推荐 | 跨境卖家时差不用熬夜守店 | `local_workspace` | `local_compute` | `HITL` |
| 239 | 分人群推荐 | 自媒体人一稿多平台不用重写三遍 | `local_workspace` | `local_compute` | `HITL` |
| 240 | 分人群推荐 | 自媒体人选题不用刷到半夜 | `local_workspace` | `local_compute` | `HITL` |
| 241 | 分人群推荐 | 程序员报错先翻译成人话 | `local_workspace` | `local_compute` | `HITL` |
| 242 | 分人群推荐 | 程序员站会发言不用现想 | `local_workspace` | `local_compute` | `HITL` |
| 243 | 分人群推荐 | 设计师找素材不用翻硬盘 | `local_workspace` | `local_compute` | `HITL` |
| 244 | 分人群推荐 | 设计师改稿意见不用猜 | `local_workspace` | `local_compute` | `HITL` |
| 245 | 分人群推荐 | 销售跟客户不用记小本本 | `local_workspace` | `local_compute` | `HITL` |
| 246 | 分人群推荐 | 销售跟进话术不用现编 | `local_workspace` | `local_compute` | `HITL` |
| 247 | 分人群推荐 | HR筛简历不用逐份熬夜看 | `local_workspace` | `local_compute` | `HITL` |
| 248 | 分人群推荐 | HR约面试不用反复对时间 | `local_workspace` | `local_compute` | `HITL` |
| 249 | 分人群推荐 | 老师备课不用从零拼课件 | `local_workspace` | `local_compute` | `HITL` |
| 250 | 分人群推荐 | 老师家长群通知不用反复改 | `local_workspace` | `local_compute` | `HITL` |
| 251 | 组合技 | 邮箱加日历，开会不用翻聊天记录 | `local_workspace` | `local_compute` | `HITL` |
| 252 | 组合技 | 日历加天气，出门带什么一次提醒全 | `local_workspace` | `local_compute` | `HITL` |
| 253 | 组合技 | 相册加文字，家里老照片自己会讲故事 | `local_workspace` | `local_compute` | `HITL` |
| 254 | 组合技 | 购物加价保，买完还帮你盯着降价没 | `local_workspace` | `local_compute` | `HITL` |
| 255 | 组合技 | 地图加日历，出差行程不用自己拼 | `local_workspace` | `local_compute` | `HITL` |
| 256 | 组合技 | 邮箱加待办，邮件自动变成要办的事 | `local_workspace` | `local_compute` | `HITL` |
| 257 | 组合技 | 健康加日历，熬夜后别硬排早会 | `local_workspace` | `local_compute` | `HITL` |
| 258 | 组合技 | 记账加提醒，订阅扣款前先打招呼 | `local_workspace` | `local_compute` | `HITL` |
| 259 | 组合技 | 翻译加朗读，出国点菜不用比划 | `local_workspace` | `local_compute` | `HITL` |
| 260 | 组合技 | 笔记加日历，开会前提词提前备好 | `local_workspace` | `local_compute` | `HITL` |
| 261 | 组合技 | 快递加日历，收货别赶上你不在家 | `logistics_cabinet` | `user_snapshot` | `HITL, SLA=1800s` |
| 262 | 组合技 | 歌单加心情，通勤路上不用切歌 | `local_workspace` | `local_compute` | `HITL` |
| 263 | 组合技 | 文档加表格，合同数字不用肉眼核 | `local_workspace` | `local_compute` | `HITL` |
| 264 | 组合技 | 社交加日历，朋友生日再也不忘 | `local_workspace` | `local_compute` | `HITL` |
| 265 | 组合技 | 天气加穿搭，明天穿什么不用纠结 | `local_workspace` | `local_compute` | `HITL` |
| 266 | 组合技 | 发票加表格，报销不用一张张手敲 | `local_workspace` | `local_compute` | `HITL` |
| 267 | 周期与节点事项 | 双十一预售算尾款 | `taobao` | `user_snapshot` | `HITL, SLA=1800s` |
| 268 | 周期与节点事项 | 618年中大促比价 | `local_workspace` | `local_compute` | `HITL` |
| 269 | 周期与节点事项 | 春节抢票和年货 | `12306` | `user_snapshot` | `HITL, SLA=900s` |
| 270 | 周期与节点事项 | 春节红包账记清 | `local_workspace` | `local_compute` | `HITL` |
| 271 | 周期与节点事项 | 开学季清单别漏 | `local_workspace` | `local_compute` | `HITL` |
| 272 | 周期与节点事项 | 毕业季岗位匹配与简历要点核对 | `local_workspace` | `local_compute` | `HITL` |
| 273 | 周期与节点事项 | 毕业季搬家清单 | `local_workspace` | `local_compute` | `HITL` |
| 274 | 周期与节点事项 | 年度完成事项结构化归档 | `local_workspace` | `local_compute` | `HITL` |
| 275 | 周期与节点事项 | 年终奖算个税 | `gov_service` | `user_snapshot` | `HITL, SLA=1800s` |
| 276 | 周期与节点事项 | 报税季专项扣除 | `gov_service` | `user_snapshot` | `HITL, SLA=1800s` |
| 277 | 周期与节点事项 | 体检季报告对比 | `medical_platform` | `user_snapshot` | `HITL, SLA=1800s` |
| 278 | 周期与节点事项 | 暑假亲子游省心版 | `local_workspace` | `local_compute` | `HITL` |
| 279 | 周期与节点事项 | 寒假托管计划 | `local_workspace` | `local_compute` | `HITL` |
| 280 | 周期与节点事项 | 双十一退货期别错过 | `taobao` | `user_snapshot` | `HITL, SLA=1800s` |
| 281 | 周期与节点事项 | 教师节送礼避雷 | `local_workspace` | `local_compute` | `HITL` |
| 282 | 周期与节点事项 | 中秋送礼清单 | `local_workspace` | `local_compute` | `HITL` |
| 283 | 周期与节点事项 | 国庆出游避人潮 | `local_workspace` | `local_compute` | `HITL` |
| 284 | 周期与节点事项 | 考研冲刺计划 | `local_workspace` | `local_compute` | `HITL` |
| 285 | 能力边界契约 | 能力边界：禁止替你拍板，只能帮你摆选项 | `local_workspace` | `local_compute` | `HITL` |
| 286 | 能力边界契约 | 能力边界：禁止预测涨跌，别拿它当股神 | `finance_broker` | `user_snapshot` | `HITL, SLA=1800s` |
| 287 | 能力边界契约 | 能力边界：禁止看病开药，只能帮你整理症状 | `medical_platform` | `user_snapshot` | `HITL, SLA=1800s` |
| 288 | 能力边界契约 | 能力边界：禁止替你考试，作弊的事别找它 | `local_workspace` | `local_compute` | `HITL` |
| 289 | 能力边界契约 | 能力边界：禁止没网也干活，断网就得等 | `local_workspace` | `local_compute` | `HITL` |
| 290 | 能力边界契约 | 能力边界：禁止砍价砍到全网最低 | `local_workspace` | `local_compute` | `HITL` |
| 291 | 能力边界契约 | 能力边界：禁止记住你没交代过的事 | `local_workspace` | `local_compute` | `HITL` |
| 292 | 能力边界契约 | 能力边界：禁止替你打官司，只能帮你整理材料 | `local_workspace` | `local_compute` | `HITL` |
| 293 | 能力边界契约 | 能力边界：禁止看见照片里没有的东西 | `local_workspace` | `local_compute` | `HITL` |
| 294 | 能力边界契约 | 能力边界：禁止替你登录所有网站 | `local_workspace` | `local_compute` | `HITL` |
| 295 | 能力边界契约 | 能力边界：禁止把天气预报说成百分百准 | `local_workspace` | `local_compute` | `HITL` |
| 296 | 能力边界契约 | 能力边界：禁止替你带娃，只能帮你腾出手 | `local_workspace` | `local_compute` | `HITL` |
| 297 | 能力边界契约 | 能力边界：禁止把糊图变成高清原图 | `local_workspace` | `local_compute` | `HITL` |
| 298 | 能力边界契约 | 能力边界：禁止替你圆场，话说出去收不回 | `local_workspace` | `local_compute` | `HITL` |
| 299 | 能力边界契约 | 能力边界：禁止秒秒盯盘，实时行情得看交易所 | `finance_broker` | `user_snapshot` | `HITL, SLA=1800s` |
| 300 | 能力边界契约 | 能力边界：禁止替你交朋友，关系还得自己处 | `local_workspace` | `local_compute` | `HITL` |
