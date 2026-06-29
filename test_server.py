"""
本地测试靶场 — 用于验证扫描器功能
包含：SQL注入漏洞 + 反射型XSS漏洞
运行: python test_server.py
"""
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
import sqlite3
import html


# 初始化一个小型SQLite数据库
def init_db():
    conn = sqlite3.connect(':memory:')
    c = conn.cursor()
    c.execute("CREATE TABLE users (id INT, username TEXT, password TEXT)")
    c.execute("INSERT INTO users VALUES (1, 'admin', 'admin123')")
    c.execute("INSERT INTO users VALUES (2, 'guest', 'guest456')")
    conn.commit()
    return conn


db = init_db()


class VulnHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(f"[靶场] {args[0]}")  # 简化日志

    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)

        if parsed.path == '/':
            self._serve_home()
        elif parsed.path == '/search':
            self._serve_search(params)
        elif parsed.path == '/login':
            self._serve_login(params, 'GET')
        elif parsed.path == '/reflect':
            self._serve_reflect(params)
        else:
            self.send_error(404)

    def do_POST(self):
        content_length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_length).decode('utf-8') if content_length else ''
        params = parse_qs(body)

        parsed = urlparse(self.path)
        if parsed.path == '/login':
            self._serve_login(params, 'POST')
        elif parsed.path == '/search':
            # POST 方式的搜索
            self._serve_search(params)
        else:
            self.send_error(404)

    def _serve_home(self):
        html_content = '''<!DOCTYPE html>
<html>
<head><title>测试商城</title></head>
<body>
<h1>欢迎来到测试商城</h1>
<nav>
    <a href="/search?q=手机">搜索商品</a> |
    <a href="/login">用户登录</a> |
    <a href="/reflect?msg=hello">留言板</a>
</nav>

<h2>搜索商品</h2>
<form action="/search" method="GET">
    <input type="text" name="q" placeholder="输入商品名">
    <input type="submit" value="搜索">
</form>

<h2>用户登录</h2>
<form action="/login" method="POST">
    <input type="text" name="username" placeholder="用户名">
    <input type="password" name="password" placeholder="密码">
    <input type="submit" value="登录">
</form>

<h2>留言板</h2>
<form action="/reflect" method="GET">
    <input type="text" name="msg" placeholder="留言内容">
    <input type="submit" value="提交">
</form>
</body>
</html>'''
        self._respond(html_content)

    def _serve_search(self, params):
        q = params.get('q', [''])[0]

        # ===== 漏洞1：SQL注入 — 直接拼接SQL语句 =====
        try:
            sql = f"SELECT * FROM users WHERE username LIKE '%{q}%'"
            print(f"  [SQL] {sql}")
            cursor = db.execute(sql)
            rows = cursor.fetchall()
            result = '<h2>搜索结果</h2><ul>'
            for r in rows:
                result += f'<li>用户名: {r[1]}</li>'
            result += '</ul>'
        except Exception as e:
            result = f'<p style="color:red">数据库错误: {str(e)}</p>'

        self._respond(f'''<!DOCTYPE html>
<html><head><title>搜索结果</title></head>
<body>
<h1>搜索结果</h1>
<p>搜索关键词: {q}</p>  <!-- ===== 漏洞2：反射型XSS — 直接输出用户输入 ===== -->
{result}
<a href="/">返回首页</a>
</body></html>''')

    def _serve_login(self, params, method):
        username = params.get('username', [''])[0]
        password = params.get('password', [''])[0]

        if username:
            try:
                # ===== 漏洞3：POST方式的SQL注入 =====
                sql = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
                print(f"  [SQL] {sql}")
                cursor = db.execute(sql)
                row = cursor.fetchone()
                if row:
                    msg = f'<p style="color:green">登录成功！欢迎 {row[1]}</p>'
                else:
                    msg = f'<p style="color:red">用户名或密码错误</p>'
            except Exception as e:
                msg = f'<p style="color:red">数据库错误: {str(e)}</p>'
        else:
            msg = ''

        self._respond(f'''<!DOCTYPE html>
<html><head><title>用户登录</title></head>
<body>
<h1>用户登录</h1>
<p>尝试输入的用户名: {username}</p>  <!-- ===== 漏洞4：反射型XSS ===== -->
{msg}
<form action="/login" method="POST">
    <input type="text" name="username" placeholder="用户名">
    <input type="password" name="password" placeholder="密码">
    <input type="submit" value="登录">
</form>
<a href="/">返回首页</a>
</body></html>''')

    def _serve_reflect(self, params):
        msg = params.get('msg', [''])[0]
        # ===== 漏洞5：典型的反射型XSS =====
        self._respond(f'''<!DOCTYPE html>
<html><head><title>留言板</title></head>
<body>
<h1>留言板</h1>
<p>您的留言: {msg}</p>  <!-- 直接输出，未转义 -->
<form action="/reflect" method="GET">
    <input type="text" name="msg" placeholder="留言内容">
    <input type="submit" value="提交">
</form>
<a href="/">返回首页</a>
</body></html>''')

    def _respond(self, body):
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.end_headers()
        self.wfile.write(body.encode('utf-8'))


if __name__ == '__main__':
    server = HTTPServer(('127.0.0.1', 8888), VulnHandler)
    print('靶场启动: http://127.0.0.1:8888')
    print('漏洞点位:')
    print('  GET  /search?q=xxx       — SQL注入 + 反射XSS')
    print('  POST /login              — SQL注入 + 反射XSS')
    print('  GET  /reflect?msg=xxx    — 反射XSS')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\n靶场关闭')
        server.shutdown()
