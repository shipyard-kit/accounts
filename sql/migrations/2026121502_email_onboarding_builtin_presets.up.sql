BEGIN;

UPDATE public.email_onboarding_steps
SET
    subject = $zh_sub$欢迎加入 XConnect，你的账户已就绪$zh_sub$,
    body = $zh_body$你好 {{name}}，

欢迎加入 XWorkmate · XConnect！你的账户已经就绪，三步即可开始：

1. 登录账户：https://xconnect.svc.plus/login
2. 下载客户端：
   - Android（Google Play 公测）：https://play.google.com/apps/testing/plus.svc.xconnect
   - iOS / macOS（TestFlight 公测）：https://testflight.apple.com/join/5gPuRsBr
   - Windows（Microsoft Store）：https://apps.microsoft.com/detail/9mx4zclgfk5h
3. 在客户端中登录同一账户，选择可用入口并连接。

更喜欢自己掌控线路？我们推荐「自建优先」：一台 VPS、只开放 TCP 443，一条命令即可部署通用 / 低延迟 / 加密三条线路，接下来的邮件会附上完整步骤。

需要帮助：
- Slack 社区：{{slack_url}}
- 支持邮箱：support@xworktech.com

XWorkmate 团队$zh_body$,
    action_label = $zh_lbl$打开控制台$zh_lbl$,
    action_url = 'https://xconnect.svc.plus/panel',
    subject_en = $en_sub$Welcome to XConnect — your account is ready$en_sub$,
    body_en = $en_body$Hi {{name}},

Welcome to XWorkmate · XConnect! Your account is ready. Get started in three steps:

1. Sign in: https://xconnect.svc.plus/login
2. Download the app:
   - Android (Google Play beta): https://play.google.com/apps/testing/plus.svc.xconnect
   - iOS / macOS (TestFlight beta): https://testflight.apple.com/join/5gPuRsBr
   - Windows (Microsoft Store): https://apps.microsoft.com/detail/9mx4zclgfk5h
3. Sign in to the app with the same account, pick an available entry and connect.

Prefer to run your own line? We recommend self-hosting first: one VPS, only TCP 443 open, and a single command deploys three lines (General / Low-latency / Encrypted). Our next email walks you through it.

Need help?
- Slack community: {{slack_url}}
- Support: support@xworktech.com

The XWorkmate team$en_body$,
    action_label_en = $en_lbl$Open console$en_lbl$,
    delay_hours = 0,
    max_age_hours = 24,
    skip_paid_subscribers = FALSE,
    version = version + 1,
    updated_at = NOW()
WHERE id = 'hello'
  AND subject = 'Hello, welcome to XWorkmate'
  AND body = 'Your account is ready. Review account settings, security options and your current plan to get started.'
  AND subject_en = ''
  AND body_en = '';

UPDATE public.email_onboarding_steps
SET
    subject = $zh_sub$上手指南：一条命令自建 443 隧道 + 连接排查$zh_sub$,
    body = $zh_body$你好 {{name}}，

一、自建优先：单台 VPS、只开 TCP 443
准备：全新 Debian / Ubuntu VPS（amd64 / arm64），域名 A/AAAA 记录指向该 VPS，防火墙放行 TCP 22 / 80 / 443。
执行：
curl -fsSL https://raw.githubusercontent.com/ai-workspace-xstream/Xray-examples/main/Fluxgate-443/install.sh | bash -s -- --operation standalone --node 你的域名

自动就绪三种模式：
- 通用（VLESS + XHTTP + TLS）：兼容性最好
- 低延迟（VLESS + REALITY + Vision）：首包快，适合 AI 流式输出
- 加密（VLESS Encryption + XHTTP + TLS）：抗量子密钥交换，安全强度最高
终端会打印二维码，用 XConnect 或常用客户端扫码即可导入；再次运行同一命令可复显二维码，不会覆盖原密钥。

二、不想自建？直接在 XConnect 客户端登录账户，选择可用入口一键连接。

三、连接排查（按顺序检查）
1. 看连接状态：延迟、丢包与网络类型（Wi-Fi / 蜂窝）。
2. 分段定位：本设备 → 路由器 / 运营商 → 节点，先换网络（如切到手机热点）判断问题在哪一段。
3. 本地探测：确认能访问节点域名的 TCP 443；自建用户检查防火墙和证书续期（TCP 80）。
4. 切换模式：在通用与低延迟之间切换后重试。

仍未解决？
- Slack 社区：{{slack_url}}
- 支持邮箱：support@xworktech.com（请附上设备、网络类型和出现时间）$zh_body$,
    action_label = $zh_lbl$查看连接与节点$zh_lbl$,
    action_url = 'https://xconnect.svc.plus/panel',
    subject_en = $en_sub$Getting started: self-host a 443 tunnel in one command + troubleshooting$en_sub$,
    body_en = $en_body$Hi {{name}},

1) Self-host first: one VPS, only TCP 443
Prerequisites: a fresh Debian / Ubuntu VPS (amd64 / arm64), a domain whose A/AAAA record points to it, and TCP 22 / 80 / 443 open.
Run:
curl -fsSL https://raw.githubusercontent.com/ai-workspace-xstream/Xray-examples/main/Fluxgate-443/install.sh | bash -s -- --operation standalone --node your.domain

Three modes are ready automatically:
- General (VLESS + XHTTP + TLS): widest compatibility
- Low-latency (VLESS + REALITY + Vision): fast first byte, great for AI streaming
- Encrypted (VLESS Encryption + XHTTP + TLS): post-quantum key exchange, strongest security
The terminal prints QR codes — scan them with XConnect or your usual client. Re-running the same command shows the QR codes again without replacing your keys.

2) Don't want to self-host? Sign in to the XConnect app, pick an available entry and connect.

3) Troubleshooting (in order)
1. Check status: latency, packet loss and network type (Wi-Fi / cellular).
2. Narrow it down: this device → router / ISP → node. Try another network (e.g. a phone hotspot) to find the failing segment.
3. Local probe: confirm TCP 443 to the node domain is reachable; self-hosters should check the firewall and certificate renewal (TCP 80).
4. Switch modes: retry after switching between General and Low-latency.

Still stuck?
- Slack community: {{slack_url}}
- Support: support@xworktech.com (include your device, network type and when it happened)$en_body$,
    action_label_en = $en_lbl$View connection & nodes$en_lbl$,
    delay_hours = 24,
    max_age_hours = 72,
    skip_paid_subscribers = TRUE,
    version = version + 1,
    updated_at = NOW()
WHERE id = 'first_steps'
  AND subject = 'Your first steps'
  AND body = 'Open the regional entry pool, choose an entry available to your account, and connect in the app.'
  AND subject_en = ''
  AND body_en = '';

UPDATE public.email_onboarding_steps
SET
    subject = $zh_sub$新用户首周专享：Plus 年付 8 折 + 好友推荐奖励$zh_sub$,
    body = $zh_body$你好 {{name}}，

感谢这几天对 XConnect 的体验。注册首周内，你可以享受：

一、Plus 年订阅 8 折
在订阅页选择 Plus 年付即可享受新用户 8 折优惠：
https://xconnect.svc.plus/panel/subscription

二、好友推荐活动
1. 打开推荐页获取你的专属邀请链接：https://xconnect.svc.plus/referral
2. 分享给好友，好友通过链接注册；
3. 好友完成首单后，你获得订单金额 10% 现金返现；好友首次选择年付，额外获得 +30 天订阅延期。
（退款、拒付或违规订单不计入奖励，详见推荐页活动规则。）

连接遇到问题？先切换网络或线路模式重试，仍未解决请联系我们：
- Slack 社区：{{slack_url}}
- 支持邮箱：support@xworktech.com$zh_body$,
    action_label = $zh_lbl$查看 Plus 年付优惠$zh_lbl$,
    action_url = 'https://xconnect.svc.plus/panel/subscription',
    subject_en = $en_sub$First-week offer: 20% off Plus annual + referral rewards$en_sub$,
    body_en = $en_body$Hi {{name}},

Thanks for trying XConnect. During your first week you can enjoy:

1) 20% off the Plus annual plan
Choose Plus annual on the subscription page to get the new-user 20% discount:
https://xconnect.svc.plus/panel/subscription

2) Referral rewards
1. Open the referral page to get your invite link: https://xconnect.svc.plus/referral
2. Share it — your friend signs up through the link;
3. When your friend completes their first order you get 10% cash back; if their first plan is annual, you also get an extra 30 days of subscription.
(Refunded, charged-back or fraudulent orders are not eligible. See the referral page for full rules.)

Connection issues? Try another network or line mode first. Still stuck? Reach us:
- Slack community: {{slack_url}}
- Support: support@xworktech.com$en_body$,
    action_label_en = $en_lbl$See Plus annual offer$en_lbl$,
    delay_hours = 72,
    max_age_hours = 168,
    skip_paid_subscribers = TRUE,
    version = version + 1,
    updated_at = NOW()
WHERE id = 'discover_more'
  AND subject = 'Discover more'
  AND body = 'After basic setup, visit integrations to connect the services you use.'
  AND subject_en = ''
  AND body_en = '';

COMMIT;
