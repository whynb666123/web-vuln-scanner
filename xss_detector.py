"""
XSS检测模块 — 检测反射型跨站脚本漏洞
"""
import requests
from urllib.parse import urlencode, urlparse, urlunparse, parse_qs


class XSSDetector:
    # XSS payload 列表（从无害到危险，逐步升级）
    PAYLOADS = [
        # 基础探测（不会弹窗，降低对测试环境的影响）
        '<xss>',
        '"xss"',
        "'xss'",
        '"><xss>',
        # 反射确认 payload（这些字符正常不会被转义）
        '<script>alert(1)</script>',
        '"><script>alert(1)</script>',
        '<img src=x onerror=alert(1)>',
        '<svg onload=alert(1)>',
        "'-alert(1)-'",
        'javascript:alert(1)',
    ]

    def __init__(self, timeout=5, delay=0.2):
        self.timeout = timeout
        self.delay = delay
        self.vulnerabilities = []

    def scan(self, pages):
        """对爬虫结果进行XSS检测"""
        print(f"\n[*] 开始XSS检测，共 {len(pages)} 个页面")
        self.vulnerabilities = []

        for page in pages:
            url = page['url']

            # 1) 检测URL参数反射
            if '?' in url:
                self._test_url_params(url)

            # 2) 检测表单
            for form in page['forms']:
                self._test_form(form, url)

        print(f"[+] XSS检测完成，发现 {len(self.vulnerabilities)} 个疑似漏洞")
        return self.vulnerabilities

    def _test_url_params(self, url):
        """对URL每个参数测试XSS"""
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)

        for param_name in params:
            for payload in self.PAYLOADS:
                test_url = self._inject_param(url, param_name, payload)
                if self._is_reflected(test_url, payload):
                    self.vulnerabilities.append({
                        'type': '反射型XSS',
                        'url': url,
                        'param': param_name,
                        'payload': payload,
                        'method': 'GET',
                        'risk': '中',
                    })
                    break  # 该参数已确认漏洞，换下一个参数

    def _test_form(self, form, page_url):
        """对表单每个输入测试XSS"""
        action = form['action']
        method = form['method']

        for inp in form['inputs']:
            if inp['type'] in ('submit', 'button', 'image', 'hidden'):
                continue

            for payload in self.PAYLOADS:
                data = {i['name']: 'test' for i in form['inputs']
                        if i['name'] and i['type'] not in ('submit',)}
                data[inp['name']] = payload

                if method == 'get':
                    resp = self._send_get(action, data)
                else:
                    resp = self._send_post(action, data)

                if resp and self._payload_in_response(resp.text, payload):
                    self.vulnerabilities.append({
                        'type': '反射型XSS',
                        'url': action,
                        'param': inp['name'],
                        'payload': payload,
                        'method': method.upper(),
                        'risk': '中',
                    })
                    break

    def _is_reflected(self, url, payload):
        """发送GET请求，检查payload是否原样反射在响应中"""
        resp = self._send_get(url)
        return resp and self._payload_in_response(resp.text, payload)

    def _payload_in_response(self, text, payload):
        """
        检查 payload 是否完整出现在响应中且未被转义
        注：这是简单的反射检测，实际情况需考虑 HTML实体编码的绕过
        """
        # 去除 HTML 实体编码后再比较
        import html
        unescaped = html.unescape(text)
        return payload in unescaped or payload in text

    def _inject_param(self, url, param, payload):
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        params[param] = [payload]
        new_query = urlencode(params, doseq=True)
        return urlunparse(parsed._replace(query=new_query))

    def _send_get(self, url, params=None):
        try:
            import time
            time.sleep(self.delay)
            return requests.get(url, params=params, timeout=self.timeout,
                                headers={'User-Agent': 'Mozilla/5.0'})
        except requests.RequestException:
            return None

    def _send_post(self, url, data):
        try:
            import time
            time.sleep(self.delay)
            return requests.post(url, data=data, timeout=self.timeout,
                                 headers={'User-Agent': 'Mozilla/5.0'})
        except requests.RequestException:
            return None
