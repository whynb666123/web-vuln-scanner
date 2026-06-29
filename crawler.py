"""
爬虫模块 — 爬取目标网站，收集所有链接和表单
"""
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
import time


class Crawler:
    def __init__(self, base_url, max_depth=2, timeout=5, delay=0.3):
        self.base_url = base_url.rstrip('/')
        self.domain = urlparse(base_url).netloc
        self.max_depth = max_depth
        self.timeout = timeout
        self.delay = delay          # 请求间隔，避免打挂目标
        self.visited = set()        # 已访问URL
        self.pages = []             # 爬取结果: [ {url, forms, links}, ... ]

    def run(self):
        print(f"[*] 开始爬取: {self.base_url} (深度={self.max_depth})")
        self._crawl(self.base_url, depth=0)
        print(f"[+] 爬取完成，共发现 {len(self.pages)} 个页面")
        return self.pages

    def _crawl(self, url, depth):
        url = self._normalize_url(url)
        if depth > self.max_depth or url in self.visited:
            return
        self.visited.add(url)

        try:
            time.sleep(self.delay)
            resp = requests.get(url, timeout=self.timeout, allow_redirects=True,
                                headers={'User-Agent': 'Mozilla/5.0'})
            if 'text/html' not in resp.headers.get('Content-Type', ''):
                return
        except requests.RequestException as e:
            print(f"[-] 请求失败: {url} ({e})")
            return

        html = resp.text
        soup = BeautifulSoup(html, 'html.parser')

        # 提取表单
        forms = self._extract_forms(soup, url)

        # 提取链接
        links = self._extract_links(soup)

        self.pages.append({
            'url': url,
            'status': resp.status_code,
            'forms': forms,
            'links': links,
        })

        print(f"  [{depth}] {url} — {len(forms)}表单, {len(links)}链接")

        # 递归爬取同域链接
        for link in links:
            if urlparse(link).netloc == self.domain:
                self._crawl(link, depth + 1)

    def _extract_forms(self, soup, page_url):
        """提取页面中所有表单的详细信息"""
        forms = []
        for tag in soup.find_all('form'):
            action = tag.get('action') or ''
            method = tag.get('method', 'get').lower()
            action_url = urljoin(page_url, action)

            inputs = []
            for inp in tag.find_all(['input', 'textarea', 'select']):
                name = inp.get('name')
                if name:  # 只关心有 name 属性的输入
                    inputs.append({
                        'name': name,
                        'type': inp.get('type', 'text'),
                    })

            forms.append({
                'action': action_url,
                'method': method if method in ('get', 'post') else 'get',
                'inputs': inputs,
            })
        return forms

    def _normalize_url(self, url):
        """规范化URL：去掉末尾斜杠（除根路径外）和 fragment"""
        parsed = urlparse(url)
        path = parsed.path.rstrip('/') or '/'  # '/search/' -> '/search'
        clean = f"{parsed.scheme}://{parsed.netloc}{path}"
        if parsed.query:
            clean += f"?{parsed.query}"
        return clean

    def _extract_links(self, soup):
        """提取页面中所有同域链接"""
        links = set()
        for tag in soup.find_all('a', href=True):
            href = urljoin(self.base_url, tag['href'])
            parsed = urlparse(href)
            # 只保留同域、http/https 链接
            if parsed.netloc == self.domain and parsed.scheme in ('http', 'https'):
                clean = self._normalize_url(href)
                links.add(clean)
        return list(links)


if __name__ == '__main__':
    # 快速测试
    c = Crawler('http://testphp.vulnweb.com', max_depth=1)
    pages = c.run()
    for p in pages:
        print(f"\n{p['url']}")
        for f in p['forms']:
            print(f"  FORM -> {f['method'].upper()} {f['action']}")
            for inp in f['inputs']:
                print(f"    输入: {inp['name']} ({inp['type']})")
