#!/usr/bin/env python3
"""
Web漏洞扫描器 — 主入口
用法:
    python scanner.py http://testphp.vulnweb.com              # 基础扫描
    python scanner.py http://testphp.vulnweb.com -d 3         # 爬取深度=3
    python scanner.py http://testphp.vulnweb.com --no-xss     # 跳过XSS检测
    python scanner.py http://testphp.vulnweb.com -o result.html
"""
import argparse
import sys
from crawler import Crawler
from sqli_detector import SQLiDetector
from xss_detector import XSSDetector
from reporter import generate_report


def main():
    parser = argparse.ArgumentParser(
        description='Web漏洞扫描器 — 自动检测SQL注入与XSS漏洞',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
示例:
  python scanner.py http://testphp.vulnweb.com
  python scanner.py http://testphp.vulnweb.com -d 3 --delay 0.5
  python scanner.py http://testphp.vulnweb.com --no-sqli -o my_report.html
        '''
    )
    parser.add_argument('url', help='目标网站URL（如 http://example.com）')
    parser.add_argument('-d', '--depth', type=int, default=2,
                        help='爬取深度（默认2，建议不超过3）')
    parser.add_argument('--delay', type=float, default=0.3,
                        help='请求间隔/秒（默认0.3，越大越温和）')
    parser.add_argument('--timeout', type=int, default=5,
                        help='请求超时/秒（默认5）')
    parser.add_argument('-o', '--output', default='report.html',
                        help='报告输出路径（默认 report.html）')
    parser.add_argument('--no-sqli', action='store_true',
                        help='跳过SQL注入检测')
    parser.add_argument('--no-xss', action='store_true',
                        help='跳过XSS检测')
    parser.add_argument('--no-crawl', action='store_true',
                        help='跳过爬虫，只扫描指定URL')

    args = parser.parse_args()

    # 简单校验URL
    if not args.url.startswith('http'):
        print('[!] 请输入完整URL（以 http:// 或 https:// 开头）')
        sys.exit(1)

    print('=' * 60)
    print('  Web漏洞扫描器 v1.0')
    print('  仅供授权测试使用！')
    print('=' * 60)

    # 第一步：爬虫
    if args.no_crawl:
        from urllib.parse import urlparse
        pages = [{'url': args.url, 'status': 200, 'forms': [], 'links': []}]
        print("[*] 跳过爬虫，直接扫描指定URL")
    else:
        crawler = Crawler(args.url, max_depth=args.depth,
                          timeout=args.timeout, delay=args.delay)
        pages = crawler.run()

    if not pages:
        print('[!] 未爬取到任何页面，请检查目标URL')
        sys.exit(1)

    sqli_results = []
    xss_results = []

    # 第二步：SQL注入检测
    if not args.no_sqli:
        sqli = SQLiDetector(timeout=args.timeout, delay=args.delay)
        sqli_results = sqli.scan(pages)

    # 第三步：XSS检测
    if not args.no_xss:
        xss = XSSDetector(timeout=args.timeout, delay=args.delay)
        xss_results = xss.scan(pages)

    # 第四步：生成报告
    report_path = generate_report(pages, sqli_results, xss_results,
                                  args.url, args.output)

    # 总结
    total = len(sqli_results) + len(xss_results)
    print('\n' + '=' * 60)
    if total == 0:
        print('  [OK] 未发现漏洞')
    else:
        print(f'  [!] 共发现 {total} 个疑似漏洞')
        print(f'       SQL注入: {len(sqli_results)}')
        print(f'       XSS:     {len(xss_results)}')
    print(f'  [*] 报告: {report_path}')
    print('=' * 60)


if __name__ == '__main__':
    main()
