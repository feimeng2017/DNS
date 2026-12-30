// SB-Chain 独立 YouTube + 全局禁 QUIC 版（UDP 443/8443 退回 TCP）| Mihomo 和 Concord 通用覆写。兼容原版 fscarmen 单机 /clash、/clash2 与 SB-Chain 双机 /all。
// v2：原版 /clash 的节点通过 proxy-providers 加载，线路负载用 use 引入。
// /clash2、/all 的内联节点按名称分类。双机继续用 /all，远程节点集合仅作普通线路来源。
// 两个版本只选一个。单机订阅下，“国外代理”“YouTube”“Google服务”都走线路负载。
// 分流规则：
// 1. 第 2 层后全局 REJECT UDP 443/8443（合并替代原第 3、5 层国内 QUIC 抑制），使海外 HTTP/3 站点回退高速 TCP，避开落地机 UDP 出站瓶颈；
// 2. 将 YouTube（含对应 DNS 策略）单独拆分为独立策略组，可手动选择“落地负载 / 线路负载”，Google服务仍包含除 YouTube 外的全部谷歌服务。
// 两个客户端使用同一文件，选规则模式，不叠加旧版 DNS 覆写。
// 落地机故障时，保持“国外代理 → 落地负载”可等待恢复。手动切换后需手动改回。
// 为避免国外请求被进程白名单直连，原游戏和聊天进程白名单默认关闭。
// 如确有需要可改为 true，届时游戏和聊天进程会绕过代理，包括它们对海外服务器的访问。
// 下载器不受此开关控制，固定按第 5 层规则分流。
var restoreOldDirectApps = false;
var videoExtra = ["twitch.tv","ttvnw.net","jtvnw.net","twitchcdn.net"];
var googleThirdParty = ["recaptcha.net","firebaseio.com","firebaseapp.com","firebaseappcheck.googleapis.com","identitytoolkit.googleapis.com","securetoken.googleapis.com"];
var googleEssential = ["accounts.google.com","oauth2.googleapis.com","googleapis.cn","gvt1.com","gvt2.com","gvt3.com","xn--ngstr-lra8j.com","gemini.google.com"];
// 使用可识别域名分流，不能根据网页路径识别共用的验证码或任意嵌入视频。
// 专用下载器进程白名单（仅匹配下载软件自身进程，不拦截浏览器网页；喜欢尝鲜新下载器时在此增删进程名即可）
var directDownloaderProcesses = [
  // --- Windows 下载器 / BT / 网盘客户端 ---
  "imFile.exe",
  "IDMan.exe",               // Internet Download Manager
  "Motrix.exe",              // Motrix
  "gopeed.exe",              // Gopeed
  "ABDownloadManager.exe",   // AB Download Manager
  "NeatDM.exe",              // Neat Download Manager
  "XDown.exe",               // XDown
  "fdm.exe",                 // Free Download Manager
  "aria2c.exe",              // Aria2
  "qbittorrent.exe",         // qBittorrent
  "qbittorrent-nox.exe",
  "BitComet.exe",            // 比特彗星
  "BitComet_x64.exe",
  "Transmission.exe",
  "uTorrent.exe",
  "WebTorrent.exe",
  "Tixati.exe",
  "Deluge.exe",
  "BiglyBT.exe",
  "Folx.exe",
  "Thunder.exe",             // 迅雷
  "NetTransport.exe",
  "DownloadService.exe",
  "baidunetdisk.exe",        // 百度网盘
  "Weiyun.exe",              // 微云
  "aDrive.exe",              // 阿里云盘
  "quarkpan.exe",            // 夸克网盘
  "115.exe",                 // 115 网盘
  "CloudDrive.exe",
  // --- macOS / Linux 同名无后缀兼容 ---
  "imFile", "Motrix", "gopeed", "fdm", "aria2c", "qbittorrent",
  "BitComet", "Transmission", "uTorrent", "WebTorrent", "Folx", "Thunder",
  // --- Android 下载器 / BT / 网盘包名 ---
  "com.xunlei.downloadprovider",        // 手机迅雷
  "com.baidu.netdisk",                  // 百度网盘
  "com.dv.adm",                         // ADM
  "com.dv.adm.pay",
  "idm.internet.download.manager",      // 1DM
  "idm.internet.download.manager.plus", // 1DM+
  "com.gopeed",                         // Gopeed
  "org.proninyaroslav.libretorrent",    // LibreTorrent
  "com.utorrent.client",
  "com.bittorrent.client"
];

// 浏览器防 WebRTC 裸 IP / 非标端口兜底进程列表（Windows + Android；iOS 由上方 STUN 层与系统环境处理）
var browserAntiLeakProcesses = [
  "msedge.exe",
  "msedgewebview2.exe",
  "chrome.exe",
  "firefox.exe",
  "brave.exe",
  "com.microsoft.emmx",
  "com.android.chrome",
  "org.mozilla.firefox",
  "com.brave.browser"
];

function buildProcessRules(list, target) {
  var out = [];
  for (var i = 0; i < list.length; i++) {
    out.push("PROCESS-NAME," + list[i] + "," + target);
  }
  return out;
}

function buildDownloaderRules(list) {
  var out = [];
  for (var i = 0; i < list.length; i++) {
    var p = "(PROCESS-NAME," + list[i] + ")";
    out.push("AND,(" + p + ",(GEOSITE,cn)),国内直连");
    out.push("AND,(" + p + ",(GEOIP,CN)),国内直连");
    out.push("AND,(" + p + ",(DOMAIN-REGEX,.)),国外代理");
    out.push("AND,((NETWORK,udp)," + p + ",(DOMAIN-REGEX,.)),REJECT");
    out.push("PROCESS-NAME," + list[i] + ",国内直连");
  }
  return out;
}

function buildBrowserUdpAntiLeakRules(list) {
  var out = [];
  for (var i = 0; i < list.length; i++) {
    out.push("AND,((PROCESS-NAME," + list[i] + "),(NETWORK,udp)),国外代理");
    out.push("AND,((PROCESS-NAME," + list[i] + "),(NETWORK,udp)),REJECT");
  }
  return out;
}

var ruleProviders = {
  "Telegram": {
    "type": "http",
    "format": "yaml",
    "interval": 86400,
    "behavior": "classical",
    "proxy": "国外代理",
    "url": "https://fastly.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Telegram/Telegram_No_Resolve.yaml",
    "path": "./ruleset/blackmatrix7/Telegram.yaml"
  }
};

var snifferConfig = {
  "enable": true,
  "force-dns-mapping": true,
  "parse-pure-ip": true,
  "override-destination": true,
  "sniff": {
    "HTTP": {
      "ports": [80, "8080-8880"],
      "override-destination": true
    },
    "TLS": {
      "ports": [443, 8443],
      "override-destination": true
    },
    "QUIC": {
      "ports": [443, 8443],
      "override-destination": true
    }
  },
  "skip-domain": [
    "Mijia Cloud",
    "+.push.apple.com"
  ]
};

// 境外 DoH 使用 IP 端点，并固定经国外代理连接。
var foreignDns = [
  "https://1.1.1.1/dns-query#国外代理",
  "https://8.8.8.8/dns-query#国外代理"
];

// 国内 DoH 使用官方 IPv4 端点（证书 SAN 均含对应 IP），免去明文 53 引导与物理网卡 IPv6 依赖。
var directDns = [
  "https://223.5.5.5/dns-query",
  "https://1.12.12.12/dns-query"
];

// 用于 nameserver-policy：显式标注 #DIRECT，在 respect-rules: true 下直接出站不回查路由规则表。
var directPolicyDns = [
  "https://223.5.5.5/dns-query#DIRECT",
  "https://1.12.12.12/dns-query#DIRECT"
];

var dnsConfig = {
  "enable": true,
  "ipv6": true,
  "cache-algorithm": "arc",
  "respect-rules": true,
  "direct-nameserver-follow-policy": true,
  "use-hosts": true,
  "use-system-hosts": false,
  "enhanced-mode": "fake-ip",
  "fake-ip-range": "198.18.0.1/16",
  // 若自定义 VPN 地址，请确保它与下面的 Fake-IP 地址池不重叠。
  "fake-ip-range6": "2001:2:0:1::1/64",
  "fake-ip-filter-mode": "blacklist",
  "fake-ip-filter": [
    "geosite:private",
    "+.lan",
    "+.local",
    "localhost.ptlogin2.qq.com",
    "localhost.sec.qq.com",
    "+.market.xiaomi.com",
    "+.msftconnecttest.com",
    "+.msftncsi.com",
    "time.*.com",
    "time.*.gov",
    "time.*.apple.com",
    "time1.cloud.tencent.com",
    "+.ntp.org.cn",
    "+.pool.ntp.org"
  ],
  // 外部解析使用 IPv4 地址的 DoH，私有域名按下方策略交给系统。
  "default-nameserver": directDns.slice(),
  "direct-nameserver": directDns.slice(),
  "nameserver": foreignDns.slice(),
  "nameserver-policy": {
    "geosite:private": [
      "system"
    ],
    "+.googleapis.cn": foreignDns.slice(),
    "geosite:apple-cn": directPolicyDns.slice(),
    "geosite:microsoft@cn": directPolicyDns.slice(),
    "geosite:cn": directPolicyDns.slice()
  },
  "proxy-server-nameserver": directDns.slice()
};

// Mihomo 沿用原版 mixed，Concord 使用其内置网络栈。
var tunConfig = {
  "stack": "mixed",
  "enable": true,
  "dns-hijack": ["any:53", "tcp://any:53"],
  "auto-route": true,
  "auto-detect-interface": true,
  "strict-route": true,
  "route-exclude-address": [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8"
  ]
};

var rules = [].concat(
  [
    // 局域网/私有与保留地址统一走国内直连：用于显式代理端口入站及规则兜底；
    // TUN route-exclude-address 另在 OS 路由层一一对应排除
    "IP-CIDR,0.0.0.0/8,国内直连,no-resolve",
    "IP-CIDR,10.0.0.0/8,国内直连,no-resolve",
    "IP-CIDR,100.64.0.0/10,国内直连,no-resolve",
    "IP-CIDR,127.0.0.0/8,国内直连,no-resolve",
    "IP-CIDR,169.254.0.0/16,国内直连,no-resolve",
    "IP-CIDR,172.16.0.0/12,国内直连,no-resolve",
    "IP-CIDR,192.168.0.0/16,国内直连,no-resolve",
    "IP-CIDR,224.0.0.0/4,国内直连,no-resolve",
    "IP-CIDR,240.0.0.0/4,国内直连,no-resolve",
    "IP-CIDR6,::/128,国内直连,no-resolve",
    "IP-CIDR6,::1/128,国内直连,no-resolve",
    "IP-CIDR6,fc00::/7,国内直连,no-resolve",
    "IP-CIDR6,fe80::/10,国内直连,no-resolve",
    "IP-CIDR6,fec0::/10,国内直连,no-resolve",
    "IP-CIDR6,ff00::/8,国内直连,no-resolve"
  ],

  // ================= 1. 进程与应用特权补丁层（下载器直连、P2P 游戏与实时通讯） =================
    // 1b. P2P 游戏与桌面/移动端核心实时通讯（保障语音/视频/对局 STUN 与媒体流统一走国内直连，已剔除浏览器网页子进程）
  restoreOldDirectApps ? [
    "PROCESS-NAME,heroes.exe,国内直连",          // 洛奇英雄传 (核心对局/动态 P2P 房主 UDP 直连)
    "PROCESS-NAME,Weixin.exe,国内直连",          // 微信 4.0+ 新架构主进程
    "PROCESS-NAME,WeChat.exe,国内直连",          // 微信 3.x 旧版及国际版桌面进程
    "PROCESS-NAME,QQ.exe,国内直连",
    "PROCESS-NAME,WXWork.exe,国内直连",          // 企业微信
    "PROCESS-NAME,wemeetapp.exe,国内直连",       // 腾讯会议
    "PROCESS-NAME,wemeet_room.exe,国内直连",     // 腾讯会议分室
    "PROCESS-NAME,com.tencent.mm,国内直连",      // Android 微信 / WeChat (Google Play)
    "PROCESS-NAME,com.tencent.mobileqq,国内直连",// Android QQ
    "PROCESS-NAME,com.tencent.wework,国内直连",  // Android 企业微信
    "PROCESS-NAME,com.tencent.wemeet.app,国内直连", // Android 腾讯会议

  ] : [], [
    // ================= 1c. 阻断 DoT / DoQ (TCP/UDP 853) 绕过 dns-hijack =================
    // 防止系统或应用直连国内/第三方 853 加密 DNS 绕过 Fake-IP 与端口 53 劫持，强制退回内核 DNS 统一分流
    "DST-PORT,853,REJECT",

    // ================= 2. STUN / TURN 高优先级捕获层（附 UDP REJECT 防穿透兜底） =================
    // 捕获浏览器及非特权应用的 STUN/TURN 探测；若手动切换为不支持 UDP 的单节点，相邻 REJECT 阻断 UDP 防止向下穿透泄露
    "GEOSITE,category-stun,国外代理",
    "AND,((NETWORK,udp),(GEOSITE,category-stun)),REJECT",
    "DOMAIN-KEYWORD,stun,国外代理",
    "AND,((NETWORK,udp),(DOMAIN-KEYWORD,stun)),REJECT",
    "DST-PORT,3478,国外代理",
    "AND,((NETWORK,udp),(DST-PORT,3478)),REJECT",
    "DST-PORT,5349,国外代理",
    "AND,((NETWORK,udp),(DST-PORT,5349)),REJECT",
    "DST-PORT,19302-19309,国外代理",
    "AND,((NETWORK,udp),(DST-PORT,19302-19309)),REJECT",

    // ================= 2b. 全局 HTTP/3 (QUIC, UDP 443/8443) 抑制（强制退回高速 TCP） =================
    // 合并覆盖国内外站点（含 YouTube / Cloudflare / 国内 CDN 及 443/8443 裸 IP STUN），避免海外 QUIC 走落地机 UDP 出站限速；
    // 不影响外层代理协议（Hysteria2 / TUIC）、DoH（TCP 443）以及游戏/语音等高位 UDP 端口
    "AND,((NETWORK,udp),(DST-PORT,443)),REJECT",
    "AND,((NETWORK,udp),(DST-PORT,8443)),REJECT"
  ], sbServiceRules(), [
    // ================= 3b. 苹果/微软官方国内 CDN TCP 直连（置前避免被第 4 层 geolocation-!cn 遮蔽） =================
    // 仅限 TCP 放行，非标 UDP 仍向下走第 6 层防 WebRTC 泄露；整张 cn 表留在第 7 层以避开上游 cn.list 误收录域名
    "AND,((NETWORK,tcp),(GEOSITE,apple-cn)),国内直连",
    "AND,((NETWORK,tcp),(GEOSITE,microsoft@cn)),国内直连",

    // ================= 4. 海外域名与规则集优先分流（浏览器下载海外资源直接走此层） =================
    "RULE-SET,Telegram,国外代理",
    "AND,((NETWORK,udp),(RULE-SET,Telegram)),REJECT",
    "GEOSITE,geolocation-!cn,国外代理",
    "AND,((NETWORK,udp),(GEOSITE,geolocation-!cn)),REJECT"
  ],

  // ================= 5. 下载器分流 =================
  // 已知海外域名在第 4 层走代理；此处：国内直连，其余带域名的走代理，纯 IP（BT/P2P 节点）直连。
  buildDownloaderRules(directDownloaderProcesses),

  // ================= 6. 浏览器非标 UDP 防 WebRTC 裸 IP 泄露兜底 =================
  // 后置于上方全局 HTTP/3 抑制规则（网页已退回 TCP），前置于 GEOSITE,cn / GEOIP,CN；
  // 拦截网页硬编码大陆 IP + 非标端口（如 UDP 50000）或冷门国内域名 WebRTC 探测
  buildBrowserUdpAntiLeakRules(browserAntiLeakProcesses),

  [
    // 上方规则未处理的国内 UDP 全部直连（STUN、QUIC、海外服务与浏览器规则仍优先）。
    "AND,((NETWORK,udp),(GEOIP,CN)),国内直连",
    // ================= 7. 国内常规域名与 IP 直连（浏览器下载国内资源走此层） =================
    "AND,((NETWORK,tcp),(GEOSITE,cn)),国内直连",
    "AND,((NETWORK,tcp),(GEOIP,CN)),国内直连",

    // ================= 8. 最终兜底出站 =================
    // 明确指定 TCP 和 UDP 的去向，最后只保留一条拒绝规则。
    "NETWORK,tcp,国外代理",
    "NETWORK,udp,国外代理",
    "MATCH,REJECT"
  ]
);


function mergeOptions(base, extra) {
  var result = {}, k;
  for (k in base) if (Object.prototype.hasOwnProperty.call(base, k)) result[k] = base[k];
  for (k in extra) if (Object.prototype.hasOwnProperty.call(extra, k)) result[k] = extra[k];
  return result;
}
function sbServiceRules() {
  var list = [];
  function push(kind, value, group) {
    list.push(kind + "," + value + "," + group);
    list.push("AND,((NETWORK,udp),(" + kind + "," + value + ")),REJECT");
  }
  function domains(dom, dest) {
    for (var i = 0; i < dom.length; ++i) push("DOMAIN-SUFFIX", dom[i], dest);
  }
  domains(googleThirdParty, "Google服务");
  domains(videoExtra, "国外代理");
  push("GEOSITE", "youtube", "YouTube");
  push("GEOSITE", "netflix", "国外代理");
  domains(googleEssential, "Google服务");
  push("GEOSITE", "google", "Google服务");
  return list;
}
function sbDns(group) {
  return ["https://1.1.1.1/dns-query#" + group,"https://8.8.8.8/dns-query#" + group];
}
function main(config) {
  if (!config || typeof config !== "object" || Array.isArray(config))
    throw new Error("未收到 Clash 配置。请先导入原版 /clash2 或双机 /all 订阅。");
  var normal = [], chain = [], list = config.proxies;
  var providers = config["proxy-providers"];
  if (providers != null && (typeof providers !== "object" || Array.isArray(providers)))
    throw new Error("proxy-providers 格式不正确。单机请使用原版 /clash2 订阅。");
  var sources = providers ? Object.keys(providers) : [];
  // 原版 /clash 的 proxies: 可能在解析后变成 null、空数组或缺失。
  if (list == null) list = [];
  if (!Array.isArray(list)) throw new Error("proxies 需要是节点列表。请检查订阅格式。");
  if (!list.length && !sources.length)
    throw new Error("订阅没有节点或节点来源。请更新单机 /clash2 或双机 /all 订阅。");
  if (config.proxies == null) config.proxies = list;
  for (var j = 0; j < list.length; j++) {
    var p = list[j];
    if (!p || typeof p.name !== "string") throw new Error("节点名称缺失");
    // 原版会在 Reality 节点顶层附带关闭的 brutal-opts。只清理未启用的这项。
    if (p.type === "vless" && p["brutal-opts"] && p["brutal-opts"].enabled === false) {
      delete p["brutal-opts"];
    }
    // 贴合实际宽带上限（上传 100 Mbps / 下载 100 MB/s ≈ 800 Mbps），避免 Brutal 超速发包引发丢包拥塞。
    if (p.type === "hysteria2") {
      p.up = "100 Mbps";
      p.down = "800 Mbps";
    }
    if (p.name.indexOf("[链式] ") === 0) chain.push(p.name);
    else normal.push(p.name);
  }
  // proxy-providers 里的节点由内核加载，上面的循环改不到，需用 override 设置带宽（仅 hysteria 类节点使用）。
  for (var s = 0; s < sources.length; s++) {
    var pv = providers[sources[s]];
    pv.override = mergeOptions(pv.override || {}, {up: "100 Mbps", down: "800 Mbps"});
  }
  function balance(name, items) {
    return {
      name: name, type: "load-balance", strategy: "round-robin",
      proxies: items, url: "https://www.google.com/generate_204",
      interval: 300, timeout: 3000, lazy: true, "max-failed-times": 3
    };
  }
  function select(name, items) {
    return {name:name, type:"select", proxies:items.slice(), "default-selected":items[0], "empty-fallback":"REJECT"};
  }
  var proxyGroups = [], exits = [];
  var hasLine = normal.length > 0 || sources.length > 0;
  if (hasLine) {
    var line = balance("线路负载", normal);
    if (sources.length) {
      // 不在 JS 里请求订阅，保留原始地址、更新周期和健康检查，由内核加载。
      line.use = sources.slice();
      line["exclude-filter"] = "^\\[链式\\] ";
      line["empty-fallback"] = "REJECT";
    }
    proxyGroups.push(line);
  }
  if (chain.length) {
    proxyGroups.push(balance("落地负载", chain));
    exits.push("落地负载");
  }
  if (hasLine) exits.push("线路负载");
  proxyGroups.push(select("国外代理", exits), select("YouTube", exits), select("Google服务", exits), select("国内直连", ["DIRECT"]));
  // 同一脚本环境刷新订阅时，避免共用上次返回的可变配置。
  var dns = JSON.parse(JSON.stringify(dnsConfig));
  var pol = dns["nameserver-policy"];
  pol["geosite:youtube"] = sbDns("YouTube");
  pol["geosite:netflix"] = sbDns("国外代理");
  pol["geosite:google"] = sbDns("Google服务");
  function setDns(doms,g) {
    for (var i=0;i<doms.length;i++) pol["+."+doms[i]]=sbDns(g);
  }
  setDns(googleThirdParty,"Google服务");
  setDns(googleEssential,"Google服务");
  setDns(videoExtra,"国外代理");
  config["mode"]="rule";
  config["ipv6"] = true;
  config["unified-delay"] = true;
  config["tcp-concurrent"] = true;
  config["find-process-mode"] = "strict";

  var existingTun = (config["tun"] && typeof config["tun"] === "object") ? config["tun"] : {};
  config["sniffer"] = JSON.parse(JSON.stringify(snifferConfig));
  config["dns"] = dns;
  config["tun"] = mergeOptions(existingTun, JSON.parse(JSON.stringify(tunConfig)));
  // 两个内核使用各自的虚拟地址默认值。移除订阅可能携带的旧版专用设置。
  delete config["tun"]["inet6-address"];
  delete config["tun"]["auto-redirect"];
  config["proxy-groups"] = proxyGroups;
  config["rule-providers"] = JSON.parse(JSON.stringify(ruleProviders));
  config["rules"] = rules.slice();

  config["geodata-mode"] = false;
  config["geodata-loader"] = "memconservative";
  config["geosite-matcher"] = "succinct";
  config["geo-auto-update"] = true;
  config["geo-update-interval"] = 720; // 720 小时 (30 天)
  config["geox-url"] = {
    "geoip": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat",
    "geosite": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat",
    "mmdb": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb",
    "asn": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb"
  };

  config["profile"] = {
    "store-selected": true,
    "store-fake-ip": true
  };

  return config;
}
