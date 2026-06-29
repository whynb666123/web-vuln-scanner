# Web漏洞扫描器

命令行Web漏洞扫描工具，自动检测目标网站的 **SQL注入** 和 **反射型XSS** 漏洞。

## 功能

- 🕷 **智能爬虫**：自动爬取同域页面，收集链接和表单
- 💉 **SQL注入检测**：支持报错注入 + 布尔盲注检测
- ✖️ **XSS检测**：反射型跨站脚本自动检测
- 📄 **HTML报告**：一键生成可视化扫描报告

## 快速开始

```bash
# 基础扫描（爬取深度=2）
python scanner.py http://testphp.vulnweb.com

# 深度扫描
python scanner.py http://testphp.vulnweb.com -d 3 --delay 0.5

# 只扫SQL注入
python scanner.py http://testphp.vulnweb.com --no-xss

# 自定义报告路径
python scanner.py http://testphp.vulnweb.com -o my_report.html
```

## 参数说明

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `url` | 目标网站URL | 必填 |
| `-d, --depth` | 爬取深度 | 2 |
| `--delay` | 请求间隔（秒） | 0.3 |
| `--timeout` | 请求超时（秒） | 5 |
| `-o, --output` | 报告路径 | report.html |
| `--no-sqli` | 跳过SQL注入检测 | 否 |
| `--no-xss` | 跳过XSS检测 | 否 |
| `--no-crawl` | 跳过爬虫 | 否 |

## 项目结构

```
web-scanner/
├── scanner.py          # 主入口（命令行参数）
├── crawler.py          # 爬虫模块
├── sqli_detector.py    # SQL注入检测
├── xss_detector.py     # XSS检测
├── reporter.py         # 报告生成
└── README.md
```

## 免责声明

**仅供授权安全测试和教育目的使用。** 未经授权对目标系统进行扫描可能违法，使用者需自行承担法律责任。
