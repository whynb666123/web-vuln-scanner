"""
报告模块 — 生成HTML格式的扫描报告
"""
import os
from datetime import datetime


def generate_report(pages, sqli_results, xss_results, target_url, output_path='report.html'):
    """生成HTML扫描报告"""
    total_vulns = len(sqli_results) + len(xss_results)
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    html = f'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <title>漏洞扫描报告 — {target_url}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: 'Microsoft YaHei', Arial, sans-serif; background: #f5f7fa; color: #333; }}
        .header {{ background: linear-gradient(135deg, #1a1a2e, #16213e); color: #fff; padding: 30px 40px; }}
        .header h1 {{ font-size: 24px; margin-bottom: 8px; }}
        .header p {{ color: #8892b0; font-size: 14px; }}
        .summary {{ display: flex; gap: 20px; padding: 30px 40px; }}
        .card {{ background: #fff; border-radius: 8px; padding: 20px 30px; flex: 1; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
        .card .num {{ font-size: 36px; font-weight: bold; }}
        .card .label {{ color: #888; font-size: 14px; margin-top: 4px; }}
        .card.danger .num {{ color: #e74c3c; }}
        .card.warning .num {{ color: #f39c12; }}
        .card.info .num {{ color: #3498db; }}
        .section {{ margin: 0 40px 30px; background: #fff; border-radius: 8px; padding: 24px 30px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
        .section h2 {{ font-size: 18px; border-bottom: 2px solid #3498db; padding-bottom: 10px; margin-bottom: 16px; }}
        table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
        th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid #eee; }}
        th {{ background: #f8f9fa; font-weight: 600; color: #555; }}
        tr:hover {{ background: #f8fbff; }}
        .badge {{ display: inline-block; padding: 2px 10px; border-radius: 12px; font-size: 12px; font-weight: bold; }}
        .badge-high {{ background: #ffe0e0; color: #c0392b; }}
        .badge-medium {{ background: #fef3e0; color: #e67e22; }}
        .badge-get {{ background: #e0f0ff; color: #2471a3; }}
        .badge-post {{ background: #e8f8e0; color: #27ae60; }}
        .code {{ font-family: Consolas, monospace; background: #f4f4f4; padding: 1px 6px; border-radius: 3px; font-size: 12px; }}
        .footer {{ text-align: center; padding: 20px; color: #aaa; font-size: 12px; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🔍 Web漏洞扫描报告</h1>
        <p>扫描目标: {target_url} &nbsp;|&nbsp; 扫描时间: {now} &nbsp;|&nbsp; 共扫描 {len(pages)} 个页面</p>
    </div>

    <div class="summary">
        <div class="card {'danger' if total_vulns > 0 else 'info'}">
            <div class="num">{total_vulns}</div>
            <div class="label">漏洞总数</div>
        </div>
        <div class="card danger">
            <div class="num">{len(sqli_results)}</div>
            <div class="label">SQL注入</div>
        </div>
        <div class="card warning">
            <div class="num">{len(xss_results)}</div>
            <div class="label">XSS</div>
        </div>
        <div class="card info">
            <div class="num">{len(pages)}</div>
            <div class="label">扫描页面</div>
        </div>
    </div>
'''

    # SQL注入结果
    if sqli_results:
        html += _build_vuln_table("SQL注入漏洞", sqli_results)

    # XSS结果
    if xss_results:
        html += _build_vuln_table("XSS漏洞", xss_results)

    # 所有页面列表
    html += _build_page_table(pages)

    html += f'''    <div class="footer">
        <p>Web Vulnerability Scanner — 仅供授权测试使用</p>
    </div>
</body>
</html>'''

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html)

    print(f"[+] 报告已生成: {os.path.abspath(output_path)}")
    return os.path.abspath(output_path)


def _build_vuln_table(title, vulns):
    rows = ''
    for i, v in enumerate(vulns, 1):
        risk_class = 'high' if v.get('risk') == '高' else 'medium'
        method_class = v.get('method', 'GET').lower()
        rows += f'''
            <tr>
                <td>{i}</td>
                <td><span class="badge badge-{risk_class}">{v.get('risk', '中')}</span></td>
                <td>{v['type']}</td>
                <td><span class="code">{v['url'][:80]}</span></td>
                <td><span class="code">{v['param']}</span></td>
                <td><span class="badge badge-{method_class}">{v.get('method', 'GET')}</span></td>
                <td><span class="code">{v.get('payload', '')[:50]}</span></td>
            </tr>'''

    return f'''
    <div class="section">
        <h2>⚠ {title}（{len(vulns)}个）</h2>
        <table>
            <thead>
                <tr><th>#</th><th>风险</th><th>类型</th><th>URL</th><th>参数</th><th>方法</th><th>Payload</th></tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>
    </div>'''


def _build_page_table(pages):
    rows = ''
    for i, p in enumerate(pages, 1):
        forms_count = len(p.get('forms', []))
        links_count = len(p.get('links', []))
        rows += f'''
            <tr>
                <td>{i}</td>
                <td><span class="code">{p['url'][:100]}</span></td>
                <td>{p['status']}</td>
                <td>{forms_count} 个</td>
                <td>{links_count} 个</td>
            </tr>'''

    return f'''
    <div class="section">
        <h2>📄 已爬取页面（{len(pages)}个）</h2>
        <table>
            <thead>
                <tr><th>#</th><th>URL</th><th>状态码</th><th>表单</th><th>链接</th></tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>
    </div>'''
