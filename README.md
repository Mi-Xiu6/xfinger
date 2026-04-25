# xfinger
一款适合小白的httpx + 指纹识别工具，如果好用就点点star，或者反馈哪些功能需要优化

<p align="center">
  <img src="https://img.shields.io/badge/version-1.0.0-blue" alt="version">
  <img src="https://img.shields.io/badge/python-3.6+-green" alt="python">
  <img src="https://img.shields.io/badge/license-MIT-orange" alt="license">
</p>

**xfinger** 是一款高效的域名存活探测与 Web 指纹识别工具。它能够从大量 URL 中快速筛选出存活域名，并基于自定义 YAML 指纹库精准识别 Web 应用、中间件、CMS、开发框架、安全漏洞等，同时自动评估威胁等级，是红队渗透、资产梳理及安全监控的得力助手。

## ✨ 功能特性

- **域名存活探测**：支持 `txt`/`csv` 批量导入，多线程极速检测，自动处理重定向与超时。
- **Web 指纹识别**：自定义 YAML 规则库，支持 `body`、`header`、`title`、`server`、`icon_hash`、`cert` 等多维度匹配，支持正则与 `&&` 组合条件。
- **智能威胁评级**：内置 1000+ 高危/中危关键词，自动标记 `HIGH`、`MEDIUM`、`LOW` 等级，方便优先处理高危资产。
- **丰富的信息提取**：自动提取网页标题、favicon 哈希、SSL 证书主题与颁发者，增强指纹识别能力。
- **灵活的输出控制**：支持静默/调试模式、最小威胁等级过滤、线程数/超时时间自定义，结果可保存为文本文件并安全存放于指定目录。
- **友好的终端界面**：彩色高亮输出，存活/死亡/高/中/低危一目了然，扫描进度及统计实时反馈。

## 🛠️ 依赖与安装

### 环境要求
- Python 3.6 及以上版本
- pip 包管理器

### 安装依赖
```bash
git clone https://github.com/Mi-Xiu6/xfinger.git
cd xfinger
pip install -r requirements.txt
